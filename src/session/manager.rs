use std::sync::Arc;

use async_shutdown::ShutdownManager;
use tokio::sync::{Mutex, broadcast, watch};

use crate::ShutdownReason;
use crate::session::FrameStats;
use crate::session::InitializedSession;
use crate::session::SessionContext;
use crate::session::SessionKeyData;
use crate::session::SessionKeys;
use crate::session::SessionKeysSender;
use crate::session::SessionState;
use crate::session::compositor::CompositorConfig;
use crate::session::stream::audio::AudioStreamConfig;
use crate::session::stream::audio::AudioStreamContext;
use crate::session::stream::control::ControlStreamConfig;
use crate::session::stream::video::VideoStreamConfig;
use crate::session::stream::video::VideoStreamContext;

const SESSION_SHUTDOWN_TIMEOUT_SECS: u64 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionShutdownReason {
	/// Session manager is shutting down.
	ManagerShutdown,
	/// The session was stopped by the user.
	UserStopped,
	/// The launched application exited.
	ApplicationStopped,
	/// Video packet handler stopped unexpectedly.
	VideoPacketHandlerStopped,
	/// Video encoder stopped unexpectedly.
	VideoEncoderStopped,
	/// Audio packet handler stopped unexpectedly.
	AudioPacketHandlerStopped,
	/// PulseAudio server stopped unexpectedly.
	PulseServerStopped,
	/// Audio encoder stopped unexpectedly.
	AudioEncoderStopped,
	/// Control stream stopped unexpectedly.
	ControlStreamStopped,
	/// Input handler stopped unexpectedly.
	InputHandlerStopped,
	/// Compositor stopped unexpectedly.
	CompositorStopped,
}

struct SessionManagerInner {
	/// Configuration for the compositor.
	compositor_config: CompositorConfig,

	/// Configuration for the video stream.
	video_config: VideoStreamConfig,

	/// Configuration for the audio stream.
	audio_config: AudioStreamConfig,

	/// Handed to the one session at a time this host serves.
	bridge: crate::session::compositor::SessionBridge,

	/// Opens the encoder of each session's video stream.
	encoders: Arc<dyn crate::session::stream::video::encoder::EncoderFactory>,

	/// Configuration for the control stream.
	control_config: ControlStreamConfig,

	/// Address to bind streams to.
	address: String,

	/// Time in seconds since last ping after which the stream closes.
	stream_timeout: u64,

	/// Whether to inhibit system sleep while a session is active.

	/// The currently active session, if any.
	session: Option<SessionState>,

	/// Shutdown manager for the active session, used to trigger session shutdown upon request.
	stop: ShutdownManager<SessionShutdownReason>,

	/// Sender for session keys, used to update keys from the webserver in different subsystems.
	///
	/// Subsystems that get updated are: video encoder, audio encoder and input handler.
	keys_tx: Option<SessionKeysSender>,

	/// Stream contexts received via RTSP ANNOUNCE, consumed by `start_session`.
	video_stream_context: Option<VideoStreamContext>,
	audio_stream_context: Option<AudioStreamContext>,

	/// Broadcast sender for per-frame encoding statistics.
	stats_tx: tokio::sync::broadcast::Sender<FrameStats>,

	/// Watchdog task for monitoring unexpected session shutdowns.
	stop_watcher: Option<tokio::task::JoinHandle<()>>,

	/// Monotonic identifier for the current session so a stale watchdog task
	/// whose cooperative abort has not yet run cannot tear down a newer session.
	session_id: u64,

	/// Triggers for the video and audio pipelines (used by bench / external callers).
	video_start_tx: Option<watch::Sender<bool>>,
	audio_start_tx: Option<watch::Sender<bool>>,

	/// Shutdown manager for the entire application.
	shutdown: ShutdownManager<ShutdownReason>,

	/// Where the active session's launch or resume request came from.
	client_peer: Arc<std::sync::Mutex<Option<std::net::SocketAddr>>>,

	/// Trigger token for the session manager's own shutdown trigger.
	///
	/// Used to trigger an application shutdown if the session manager stops unexpectedly.
	_trigger_token: async_shutdown::TriggerShutdownToken<ShutdownReason>,

	/// Delay token for the session manager's own shutdown trigger.
	///
	/// Used to delay shutdown until the session manager has cleaned up.
	_delay_token: async_shutdown::DelayShutdownToken<ShutdownReason>,
}

impl SessionManagerInner {
	fn reset_session(&mut self) {
		// Every teardown path ends here, so this is where the host learns the
		// session is over (before a takeover's launch, on the same channel).
		// `keys_tx` stays set while `launch_session_locked` or `start_session`
		// temporarily takes `session` across an await, so checking both keeps
		// teardown from skipping `session_ended()` on error or cancellation.
		if self.session.is_some() || self.keys_tx.is_some() {
			self.bridge.session_ended();
		}
		if let Some(handle) = self.stop_watcher.take() {
			handle.abort();
		}
		self.session = None;
		self.keys_tx = None;
		self.video_stream_context = None;
		self.audio_stream_context = None;
		self.video_start_tx = None;
		self.audio_start_tx = None;
		self.stop = ShutdownManager::new();
		*self.client_peer.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
	}
}

impl Drop for SessionManagerInner {
	fn drop(&mut self) {
		if let Some(handle) = self.stop_watcher.take() {
			handle.abort();
		}
		if self.session.is_some() {
			tracing::debug!("Stopping active session before shutdown.");
			let _ = self.stop.trigger_shutdown(SessionShutdownReason::ManagerShutdown);
		}
	}
}

#[derive(Clone)]
pub struct SessionManager {
	inner: Arc<Mutex<SessionManagerInner>>,
	/// Serializes multi-step session transitions (`launch`, `stop`, `preempt`,
	/// `update_keys`) so concurrent `/launch`, `/resume`, or `/cancel` calls
	/// cannot interleave across awaits.
	lifecycle: Arc<Mutex<()>>,
	stats_tx: broadcast::Sender<FrameStats>,
	/// Where the last launch or resume request came from.
	client_peer: Arc<std::sync::Mutex<Option<std::net::SocketAddr>>>,
	/// Why the host would turn a client away now, when it would.
	launch_refusal: crate::session::compositor::LaunchRefusal,
}

impl SessionManager {
	#[allow(clippy::too_many_arguments)]
	pub fn new(
		compositor_config: CompositorConfig,
		video_config: VideoStreamConfig,
		audio_config: AudioStreamConfig,
		bridge: crate::session::compositor::SessionBridge,
		encoders: Arc<dyn crate::session::stream::video::encoder::EncoderFactory>,
		control_config: ControlStreamConfig,
		address: String,
		stream_timeout: u64,
		shutdown: ShutdownManager<ShutdownReason>,
	) -> Result<Self, ()> {
		let trigger_token = shutdown.trigger_shutdown_token(ShutdownReason::SessionManagerShutdown);
		let delay_token = shutdown.delay_shutdown_token().map_err(|e| {
			tracing::error!("Failed to create delay shutdown token: {e:?}");
		})?;

		let launch_refusal = bridge.launch_refusal.clone();
		let client_peer = Arc::default();
		let inner = SessionManagerInner {
			compositor_config,
			video_config,
			audio_config,
			control_config,
			address,
			stream_timeout,
			bridge,
			encoders,
			session: None,
			stop: ShutdownManager::new(),
			keys_tx: None,
			video_stream_context: None,
			audio_stream_context: None,
			stats_tx: tokio::sync::broadcast::channel(256).0,
			stop_watcher: None,
			session_id: 0,
			video_start_tx: None,
			audio_start_tx: None,
			shutdown: shutdown.clone(),
			client_peer: Arc::clone(&client_peer),
			_trigger_token: trigger_token,
			_delay_token: delay_token,
		};

		let stats_tx = inner.stats_tx.clone();
		let inner = Arc::new(Mutex::new(inner));

		Ok(Self {
			inner,
			lifecycle: Arc::new(Mutex::new(())),
			stats_tx,
			client_peer,
			launch_refusal,
		})
	}

	/// Why the host would turn a client away now, when it would.
	pub fn launch_refusal(&self) -> Option<String> {
		self.launch_refusal
			.lock()
			.unwrap_or_else(|poisoned| poisoned.into_inner())
			.clone()
	}

	/// Record the address a launch or resume request came from, so the host
	/// can say who the session it is about to start belongs to.
	pub fn note_client_peer(&self, peer: Option<std::net::SocketAddr>) {
		*self.client_peer.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = peer;
	}

	/// The address the last launch or resume request came from.
	pub fn client_peer(&self) -> Option<std::net::SocketAddr> {
		*self.client_peer.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
	}

	/// Returns a receiver for per-frame encoding statistics.
	///
	/// Call **before** `initialize_session()` to receive stats from the start.
	/// Multiple receivers can be created — each receives a copy of every message.
	pub fn bench_stats_receiver(&self) -> tokio::sync::broadcast::Receiver<FrameStats> {
		self.stats_tx.subscribe()
	}

	/// Trigger the video and audio pipelines to start encoding.
	///
	/// In the normal flow, this is triggered by the control stream when the
	/// client sends `StartB`. Call this from external callers (e.g. bench binary)
	/// that have no Moonlight client. Must be called after `start_session()`.
	pub async fn trigger_streams_start(&self) {
		let inner = self.inner.lock().await;
		if let Some(start_tx) = inner.video_start_tx.as_ref() {
			let _ = start_tx.send(true);
		}
		if let Some(start_tx) = inner.audio_start_tx.as_ref() {
			let _ = start_tx.send(true);
		}
	}

	/// Set the video and audio stream contexts after receiving RTSP ANNOUNCE.
	pub async fn set_stream_context(
		&self,
		video_stream_context: VideoStreamContext,
		audio_stream_context: AudioStreamContext,
	) -> Result<(), ()> {
		let mut guard = self.inner.lock().await;
		match guard.session.as_ref() {
			Some(SessionState::Launched(_)) => {
				tracing::debug!("Stream contexts received via RTSP ANNOUNCE.");
				guard.video_stream_context = Some(video_stream_context);
				guard.audio_stream_context = Some(audio_stream_context);
				Ok(())
			},
			Some(SessionState::Initialized(_)) => {
				tracing::warn!("SetStreamContext rejected: session not yet launched (Initialized state)");
				Err(())
			},
			Some(SessionState::Active(_)) => {
				// Client is resuming an already-running session (reconnect). The video,
				// audio, and control streams are still running and re-learn the client's
				// address from its PINGs (with refreshed keys via `/resume`), so there is
				// nothing to rebuild — accept the re-ANNOUNCE without storing new contexts.
				tracing::info!("Resuming active session: accepting RTSP ANNOUNCE from reconnecting client.");
				Ok(())
			},
			None => {
				tracing::warn!("SetStreamContext rejected: no active session");
				Err(())
			},
		}
	}

	/// Get the current session context if there is an active session; otherwise return `None`.
	pub async fn get_session_context(&self) -> Result<Option<SessionContext>, ()> {
		let guard = self.inner.lock().await;
		Ok(guard.session.as_ref().map(|s| s.context().clone()))
	}

	/// Initialize a new session with the provided context.
	///
	/// The session is not launched until `launch_session` is called.
	pub async fn initialize_session(
		&self,
		context: SessionContext,
		peer: Option<std::net::SocketAddr>,
	) -> Result<(), ()> {
		let _lifecycle = self.lifecycle.lock().await;
		self.initialize_session_locked(context, peer).await
	}

	async fn initialize_session_locked(
		&self,
		mut context: SessionContext,
		peer: Option<std::net::SocketAddr>,
	) -> Result<(), ()> {
		let mut guard = self.inner.lock().await;

		if guard.session.is_some() || guard.keys_tx.is_some() {
			tracing::warn!("Session already initialized, rejecting InitializeSession command.");
			return Err(());
		}

		// Extract the raw keys from context and create the watch channel.
		let session_keys = match context.keys {
			SessionKeys::Keys(data) => data,
			SessionKeys::Rx(_) => {
				tracing::error!("Session keys already initialized as a watch receiver");
				return Err(());
			},
		};
		let (tx, rx) = watch::channel(session_keys);
		context.keys = SessionKeys::Rx(rx);

		// Record the expected peer before publishing the session so RTSP/UDP
		// handlers cannot observe the session with an unset peer.
		self.note_client_peer(peer);

		let compositor_config = guard.compositor_config.clone();
		let video_config = guard.video_config.clone();
		let audio_config = guard.audio_config.clone();
		let control_config = guard.control_config.clone();
		let address = guard.address.clone();
		let stop = guard.stop.clone();
		let stats_tx = guard.stats_tx.clone();
		let bridge = guard.bridge.clone();
		let encoders = guard.encoders.clone();
		let session = match InitializedSession::new(
			compositor_config,
			video_config,
			audio_config,
			control_config,
			address,
			context,
			self.client_peer.clone(),
			stop,
			stats_tx,
			bridge,
			encoders,
		)
		.await
		{
			Ok(session) => session,
			Err(()) => {
				self.note_client_peer(None);
				return Err(());
			},
		};
		guard.session = Some(SessionState::Initialized(session));
		guard.session_id = guard.session_id.wrapping_add(1);

		spawn_session_watchdog(&self.inner, &self.lifecycle, &mut guard);
		tracing::info!("Session initialized successfully, waiting to be launched.");

		// Set the keys sender here so that it is not set if session initialization failed.
		guard.keys_tx = Some(tx);
		Ok(())
	}

	/// Launch the session by starting the compositor and application, but don't start streams until RTSP ANNOUNCE is received.
	pub async fn launch_session(&self) -> Result<(), ()> {
		let _lifecycle = self.lifecycle.lock().await;
		self.launch_session_locked().await
	}

	async fn launch_session_locked(&self) -> Result<(), ()> {
		let session = {
			let mut guard = self.inner.lock().await;
			match guard.session.take() {
				Some(SessionState::Initialized(session)) => session,
				Some(SessionState::Launched(launched)) => {
					guard.session = Some(SessionState::Launched(launched));
					tracing::warn!("LaunchSession rejected: session already launched");
					return Err(());
				},
				Some(SessionState::Active(active)) => {
					guard.session = Some(SessionState::Active(active));
					tracing::warn!("LaunchSession rejected: session already active");
					return Err(());
				},
				None => {
					tracing::warn!("LaunchSession rejected: no active session");
					return Err(());
				},
			}
		};

		tracing::info!("Launching session (starting compositor and app).");
		match session.launch().await {
			Ok(launched) => {
				let mut guard = self.inner.lock().await;
				guard.session = Some(SessionState::Launched(launched));
				tracing::info!("Session launched successfully, waiting for RTSP ANNOUNCE.");
				Ok(())
			},
			Err(()) => {
				let (stop, shutdown) = {
					let mut guard = self.inner.lock().await;
					let stop = guard.stop.clone();
					let shutdown = guard.shutdown.clone();
					guard.reset_session();
					(stop, shutdown)
				};
				let _ = stop.trigger_shutdown(SessionShutdownReason::ManagerShutdown);
				let _ = wait_for_session_shutdown(&stop, &shutdown, SESSION_SHUTDOWN_TIMEOUT_SECS).await;
				tracing::error!("Failed to launch session, waiting for new session.");
				Err(())
			},
		}
	}

	/// Start the video and audio streams.
	///
	/// Returns `Ok(())` only after all three streams (video, audio, control) are
	/// successfully constructed. Returns `Err(())` if any stream fails to initialize.
	pub async fn start_session(&self) -> Result<(), ()> {
		let _lifecycle = self.lifecycle.lock().await;
		let (launched, video_stream_context, audio_stream_context, stop) = {
			let mut guard = self.inner.lock().await;
			match guard.session.as_ref() {
				Some(SessionState::Launched(_)) => {
					let Some(video_stream_context) = guard.video_stream_context.take() else {
						tracing::error!("StartSession rejected: VideoStreamContext not set");
						return Err(());
					};
					let Some(audio_stream_context) = guard.audio_stream_context.take() else {
						tracing::error!("StartSession rejected: AudioStreamContext not set");
						return Err(());
					};
					let Some(SessionState::Launched(launched)) = guard.session.take() else {
						unreachable!();
					};
					(launched, video_stream_context, audio_stream_context, guard.stop.clone())
				},
				Some(SessionState::Initialized(_)) => {
					tracing::warn!("StartSession rejected: session not yet launched");
					return Err(());
				},
				Some(SessionState::Active(active)) => {
					// Resume (reconnect): the streams are already running, so PLAY is a
					// no-op — the client picks up the existing streams once it PINGs.
					// The reconnecting client is a fresh Moonlight session that expects
					// frame numbers to start at 1, so reset the video frame counters and
					// force an IDR; otherwise it sees the running counter as a huge frame
					// gap and reports a poor connection.
					active.reset_video_stream();
					tracing::info!(
						"Resuming active session: resetting video frame counter and treating PLAY as no-op."
					);
					return Ok(());
				},
				None => {
					tracing::warn!("StartSession rejected: no active session");
					return Err(());
				},
			}
		};

		tracing::info!("Starting session streams.");
		let mut guard = self.inner.lock().await;
		let video_config = guard.video_config.clone();
		let stream_timeout = guard.stream_timeout;
		match launched
			.start(
				video_config,
				stream_timeout,
				video_stream_context,
				audio_stream_context,
				stop.clone(),
			)
			.await
		{
			Ok((active, video_start_tx, audio_start_tx)) => {
				guard.session = Some(SessionState::Active(active));
				guard.video_start_tx = Some(video_start_tx);
				guard.audio_start_tx = Some(audio_start_tx);
				Ok(())
			},
			Err(()) => {
				let shutdown = guard.shutdown.clone();
				guard.reset_session();
				drop(guard);
				let _ = stop.trigger_shutdown(SessionShutdownReason::ManagerShutdown);
				let _ = wait_for_session_shutdown(&stop, &shutdown, SESSION_SHUTDOWN_TIMEOUT_SECS).await;
				tracing::error!("Failed to start session streams.");
				Err(())
			},
		}
	}

	/// Stop the session and return to Uninitialized state.
	pub async fn stop_session(&self) -> Result<(), ()> {
		let _lifecycle = self.lifecycle.lock().await;
		self.stop_session_locked().await
	}

	async fn stop_session_locked(&self) -> Result<(), ()> {
		let (stop, shutdown) = {
			let mut guard = self.inner.lock().await;
			if guard.session.is_none() && guard.keys_tx.is_none() {
				return Ok(());
			}
			let stop = guard.stop.clone();
			let shutdown = guard.shutdown.clone();

			// Drop session first, which drops the Application.
			guard.reset_session();
			(stop, shutdown)
		};

		// Then trigger shutdown of the compositor & streams.
		let _ = stop.trigger_shutdown(SessionShutdownReason::UserStopped);

		wait_for_session_shutdown(&stop, &shutdown, SESSION_SHUTDOWN_TIMEOUT_SECS).await?;
		tracing::info!("Session stopped by user, waiting for new session.");
		Ok(())
	}

	/// Initialize and launch a new session under a single lifecycle lock,
	/// tearing down the partial session on error or timeout so concurrent
	/// requests cannot interleave with cleanup.
	pub(crate) async fn launch_new_session(
		&self,
		context: SessionContext,
		peer: Option<std::net::SocketAddr>,
		timeout: std::time::Duration,
	) -> Result<(), LaunchSessionError> {
		let _lifecycle = self.lifecycle.lock().await;
		self.initialize_session_locked(context, peer)
			.await
			.map_err(|()| LaunchSessionError::Initialize)?;
		match tokio::time::timeout(timeout, self.launch_session_locked()).await {
			Ok(Ok(())) => Ok(()),
			Ok(Err(())) => {
				let _ = self.stop_session_locked().await;
				Err(LaunchSessionError::Launch)
			},
			Err(_) => {
				tracing::error!("Timed out waiting for application launch result.");
				let _ = self.stop_session_locked().await;
				Err(LaunchSessionError::Launch)
			},
		}
	}

	/// Resume a session under a single lifecycle lock: preempt an active
	/// session for the new client or rotate keys on an active session if no
	/// preemption applied.
	pub(crate) async fn resume_session(
		&self,
		keys: SessionKeyData,
		peer: Option<std::net::SocketAddr>,
	) -> Result<(), ResumeSessionError> {
		let _lifecycle = self.lifecycle.lock().await;
		let context = {
			let guard = self.inner.lock().await;
			match guard.session.as_ref() {
				Some(session @ (SessionState::Active(_) | SessionState::Launched(_))) => {
					Some(session.context().clone())
				},
				_ => None,
			}
		};
		if let Some(context) = context {
			tracing::info!("A client is taking over the active session; restarting it for the new client.");
			self.stop_session_locked()
				.await
				.map_err(|()| ResumeSessionError::Preempt)?;
			let context = SessionContext {
				keys: SessionKeys::new(keys.remote_input_key, keys.remote_input_key_id),
				..context
			};
			self.initialize_session_locked(context, peer)
				.await
				.map_err(|()| ResumeSessionError::Preempt)?;
			self.launch_session_locked()
				.await
				.map_err(|()| ResumeSessionError::Preempt)?;
			return Ok(());
		}

		let guard = self.inner.lock().await;
		if guard.stop.is_shutdown_triggered() {
			tracing::warn!("Session is shutting down; rejecting resume key update.");
			return Err(ResumeSessionError::UpdateKeys);
		}
		if !matches!(guard.session.as_ref(), Some(SessionState::Active(_))) {
			tracing::warn!("No active streaming session to update keys for.");
			return Err(ResumeSessionError::UpdateKeys);
		}
		if let Some(keys_tx) = &guard.keys_tx {
			self.note_client_peer(peer);
			keys_tx.send_replace(keys);
		} else {
			tracing::warn!("Active streaming session has no key sender; rejecting resume.");
			return Err(ResumeSessionError::UpdateKeys);
		}
		Ok(())
	}

	/// A client asked to resume while a session is active. That client is
	/// either another device or a reconnecting one whose old streams are
	/// stale either way, so take the session over: stop it and launch a fresh
	/// one under the resuming client's keys. Returns `false` when there was
	/// nothing to take over, in which case the caller resumes as usual.
	pub async fn preempt_session(&self, keys: SessionKeyData, peer: Option<std::net::SocketAddr>) -> Result<bool, ()> {
		let _lifecycle = self.lifecycle.lock().await;
		let context = {
			let guard = self.inner.lock().await;
			match guard.session.as_ref() {
				Some(session @ (SessionState::Active(_) | SessionState::Launched(_))) => session.context().clone(),
				_ => return Ok(false),
			}
		};
		tracing::info!("A client is taking over the active session; restarting it for the new client.");
		self.stop_session_locked().await?;
		let context = SessionContext {
			keys: SessionKeys::new(keys.remote_input_key, keys.remote_input_key_id),
			..context
		};
		self.initialize_session_locked(context, peer).await?;
		self.launch_session_locked().await?;
		Ok(true)
	}

	/// Update the session keys for the active session.
	pub(crate) async fn update_keys(&self, keys: SessionKeyData, peer: Option<std::net::SocketAddr>) -> Result<(), ()> {
		let _lifecycle = self.lifecycle.lock().await;
		let guard = self.inner.lock().await;

		if guard.stop.is_shutdown_triggered() {
			tracing::warn!("Session is shutting down; rejecting resume key update.");
			return Err(());
		}

		if !matches!(guard.session.as_ref(), Some(SessionState::Active(_))) {
			tracing::warn!("No active streaming session to update keys for.");
			return Err(());
		}

		if let Some(keys_tx) = &guard.keys_tx {
			self.note_client_peer(peer);
			keys_tx.send_replace(keys);
		} else {
			tracing::warn!("Active streaming session has no key sender; rejecting resume.");
			return Err(());
		}

		Ok(())
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LaunchSessionError {
	Initialize,
	Launch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResumeSessionError {
	Preempt,
	UpdateKeys,
}

/// Maximum time a launched session may wait for RTSP PLAY before teardown.
const LAUNCH_NEGOTIATION_TIMEOUT_SECS: u64 = 30;

/// Spawn a watchdog task to monitor the session for unexpected shutdowns.
fn spawn_session_watchdog(
	inner: &Arc<Mutex<SessionManagerInner>>,
	lifecycle: &Arc<Mutex<()>>,
	guard: &mut SessionManagerInner,
) {
	if guard.stop_watcher.is_some() {
		tracing::error!("Session watchdog already running, not spawning another.");
		return;
	}

	let inner = inner.clone();
	let lifecycle = lifecycle.clone();
	let stop = guard.stop.clone();
	let shutdown = guard.shutdown.clone();
	let session_id = guard.session_id;
	let handle = tokio::spawn(async move {
		let launch_deadline = tokio::time::sleep(std::time::Duration::from_secs(LAUNCH_NEGOTIATION_TIMEOUT_SECS));
		tokio::pin!(launch_deadline);
		let mut launch_deadline_active = true;

		loop {
			tokio::select! {
				reason = stop.wait_shutdown_triggered() => {
					if reason == SessionShutdownReason::UserStopped {
						tracing::info!("Session shutdown requested by user.");
					} else {
						tracing::warn!("Session stopped unexpectedly (reason: {reason:?}), waiting for new session.");
					}
					break;
				},
				_ = shutdown.wait_shutdown_triggered() => {
					tracing::debug!("Global shutdown triggered, stopping active session.");
					let _ = stop.trigger_shutdown(SessionShutdownReason::ManagerShutdown);
					break;
				},
				_ = &mut launch_deadline, if launch_deadline_active => {
					let _lifecycle = lifecycle.lock().await;
					let should_timeout = {
						let guard = inner.lock().await;
						if guard.session_id != session_id {
							return;
						}
						!matches!(guard.session.as_ref(), Some(SessionState::Active(_)))
							&& (guard.session.is_some() || guard.keys_tx.is_some())
					};
					if should_timeout {
						tracing::warn!("Launched session did not reach RTSP PLAY within {LAUNCH_NEGOTIATION_TIMEOUT_SECS}s; tearing down.");
						let _ = stop.trigger_shutdown(SessionShutdownReason::ControlStreamStopped);
						{
							let mut guard = inner.lock().await;
							if guard.session_id != session_id {
								return;
							}
							let _ = guard.stop_watcher.take();
							guard.reset_session();
						}
						let _ = wait_for_session_shutdown(&stop, &shutdown, SESSION_SHUTDOWN_TIMEOUT_SECS).await;
						return;
					}
					launch_deadline_active = false;
				},
			}
		}

		// Serialize teardown against `/launch`, `/resume`, and `/cancel` so no
		// new session tries to bind UDP ports before `stop` finishes draining.
		let _lifecycle = lifecycle.lock().await;
		{
			let mut guard = inner.lock().await;
			if guard.session_id != session_id || (guard.session.is_none() && guard.keys_tx.is_none()) {
				return;
			}
			// Detach our own handle before `reset_session()` so it does not
			// abort this task before `wait_for_session_shutdown` runs.
			let _ = guard.stop_watcher.take();
			guard.reset_session();
		}

		let _ = wait_for_session_shutdown(&stop, &shutdown, SESSION_SHUTDOWN_TIMEOUT_SECS).await;
	});
	guard.stop_watcher = Some(handle);
}

/// Wait for the session to shut down within the given timeout.
///
/// If the session does not shut down in time, triggers a global application
/// shutdown to prevent orphaned tasks and resource leaks.
async fn wait_for_session_shutdown(
	stop: &ShutdownManager<SessionShutdownReason>,
	shutdown: &ShutdownManager<ShutdownReason>,
	timeout_secs: u64,
) -> Result<(), ()> {
	match tokio::time::timeout(
		std::time::Duration::from_secs(timeout_secs),
		stop.wait_shutdown_complete(),
	)
	.await
	{
		Ok(_) => Ok(()),
		Err(_) => {
			tracing::error!("Session shutdown timed out after {timeout_secs}s — triggering application shutdown.");
			let _ = shutdown.trigger_shutdown(ShutdownReason::SessionManagerShutdown);
			Err(())
		},
	}
}
