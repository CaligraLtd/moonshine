use std::sync::Arc;

use async_shutdown::ShutdownManager;
use manager::SessionShutdownReason;
use tokio::sync::watch;

use crate::session::compositor::CompositorConfig;
use crate::session::stream::audio::AudioChannels;
use crate::session::stream::audio::AudioStream;
use crate::session::stream::audio::AudioStreamConfig;
use crate::session::stream::audio::AudioStreamContext;
use crate::session::stream::control::ControlStream;
use crate::session::stream::control::ControlStreamContext;
use crate::session::stream::video::FrameStats;
use crate::session::stream::video::VideoStream;
use crate::session::stream::video::VideoStreamContext;
use crate::session::stream::video::VideoStreamHandle;
use crate::session::stream::video::encoder::EncoderFactory;

use self::application::ApplicationConfig;
use self::compositor::Compositor;
use self::compositor::LaunchedCompositor;
use self::compositor::frame::HdrModeState;
use self::stream::control::ControlStreamConfig;
use self::stream::video::VideoStreamConfig;

pub mod application;
pub mod compositor;
pub mod manager;
pub mod stream;

/// Timeout in seconds for the HTTP launch endpoint to wait for the session to launch.
pub(crate) const APP_LAUNCH_HTTP_TIMEOUT_SECS: u64 = 60;

/// Raw session encryption key data.
#[derive(Clone, Debug)]
pub struct SessionKeyData {
	/// AES GCM key used for encoding video / audio / control messages.
	pub remote_input_key: Vec<u8>,

	/// AES GCM initialization vector for video / audio / control messages.
	pub remote_input_key_id: i64,
}

pub(crate) type SessionKeysReceiver = watch::Receiver<SessionKeyData>;
pub(crate) type SessionKeysSender = watch::Sender<SessionKeyData>;

/// Session keys — either raw keys or a watch receiver.
#[derive(Clone, Debug)]
pub enum SessionKeys {
	Keys(SessionKeyData),
	Rx(SessionKeysReceiver),
}

impl SessionKeys {
	pub(crate) fn new(remote_input_key: Vec<u8>, remote_input_key_id: i64) -> Self {
		Self::Keys(SessionKeyData {
			remote_input_key,
			remote_input_key_id,
		})
	}

	pub(crate) fn clone_rx(&self) -> Option<SessionKeysReceiver> {
		match self {
			Self::Rx(rx) => Some(rx.clone()),
			_ => None,
		}
	}
}

/// Context for a session.
///
/// This is created at launch time and contains all the information about the session
/// that is needed to start the compositor, application, and streams.
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct SessionContext {
	/// Application to launch.
	pub application: ApplicationConfig,

	/// ID of the application as reported to the client.
	pub application_id: i32,

	/// Resolution of the video stream (width, height).
	pub resolution: (u32, u32),

	/// Refresh rate of the video stream (in Hz).
	pub refresh_rate: u32,

	/// Encryption keys for encoding traffic.
	pub keys: SessionKeys,

	/// Audio channel count (2, 6, or 8).
	pub audio_channels: AudioChannels,

	/// Audio channel mask.
	pub audio_channel_mask: u32,

	/// If true, the compositor will be launched with HDR support.
	pub hdr: bool,
}

/// The state of the session. This enum enforces the session lifecycle:
///
/// 1. `Initialized` — Session created; compositor and app not yet started.
/// 2. `Launched` — Compositor and app are running; waiting for RTSP negotiation.
/// 3. `Active` — Streams are active.
enum SessionState {
	/// Session initialized; compositor and app not yet started.
	Initialized(InitializedSession),
	/// Compositor and app launched; waiting for RTSP PLAY.
	Launched(LaunchedSession),
	/// Streams active.
	Active(ActiveSession),
}

impl SessionState {
	fn context(&self) -> &SessionContext {
		match self {
			Self::Initialized(session) => session.context(),
			Self::Launched(launched) => launched.context(),
			Self::Active(active) => active.context(),
		}
	}
}

/// Initialized session state — components created, compositor and app not yet started.
pub(crate) struct InitializedSession {
	context: SessionContext,
	compositor: Compositor,
	audio_stream: AudioStream,
	video_stream: VideoStream,
	control_stream: ControlStream,
	hdr_metadata_rx: watch::Receiver<HdrModeState>,
	stop: ShutdownManager<SessionShutdownReason>,
}

impl InitializedSession {
	#[allow(clippy::too_many_arguments)]
	pub(crate) async fn new(
		compositor_config: CompositorConfig,
		video_config: VideoStreamConfig,
		audio_config: AudioStreamConfig,
		control_config: ControlStreamConfig,
		address: String,
		context: SessionContext,
		expected_peer: Arc<std::sync::Mutex<Option<std::net::SocketAddr>>>,
		stop: ShutdownManager<SessionShutdownReason>,
		stats_tx: tokio::sync::broadcast::Sender<FrameStats>,
		bridge: self::compositor::SessionBridge,
		encoders: Arc<dyn EncoderFactory>,
	) -> Result<Self, ()> {
		// Create HDR metadata watch channel.
		let (hdr_metadata_tx, hdr_metadata_rx) = watch::channel(HdrModeState::new(context.hdr));

		// Create compositor, audio stream, video stream and control stream.
		let (compositor, handles) =
			Compositor::new(compositor_config, (&context).into(), stop.clone(), bridge, encoders);
		let audio_stream = AudioStream::new(
			audio_config,
			address.clone(),
			handles.audio_rx,
			handles.audio_wanted,
			expected_peer.clone(),
			stop.clone(),
		)
		.await?;
		let video_stream = VideoStream::new(
			video_config.clone(),
			address.clone(),
			handles.frame_rx,
			handles.dmabuf_wanted,
			handles.encoders,
			expected_peer.clone(),
			hdr_metadata_tx,
			stop.clone(),
			stats_tx,
		)
		.await?;
		let control_stream =
			ControlStream::new(control_config, address, handles.input_tx, expected_peer, stop.clone())?;

		Ok(Self {
			context,
			compositor,
			audio_stream,
			video_stream,
			control_stream,
			hdr_metadata_rx,
			stop,
		})
	}

	pub(crate) fn context(&self) -> &SessionContext {
		&self.context
	}

	/// Launch the session. Upstream started a compositor and an application
	/// here; Composer is both, so this only tells it which size to adopt.
	pub(crate) async fn launch(self) -> Result<LaunchedSession, ()> {
		let Self {
			context,
			compositor,
			audio_stream,
			video_stream,
			control_stream,
			hdr_metadata_rx,
			stop: _stop,
		} = self;

		let launched_compositor = compositor.launch()?;

		Ok(LaunchedSession {
			context,
			audio_stream,
			video_stream,
			launched_compositor,
			control_stream,
			hdr_metadata_rx,
		})
	}
}

/// Launched session state — compositor and app running, waiting for RTSP negotiation.
pub(crate) struct LaunchedSession {
	context: SessionContext,
	audio_stream: AudioStream,
	video_stream: VideoStream,
	launched_compositor: LaunchedCompositor,
	control_stream: ControlStream,
	hdr_metadata_rx: watch::Receiver<HdrModeState>,
}

impl LaunchedSession {
	pub(crate) fn context(&self) -> &SessionContext {
		&self.context
	}

	pub(crate) async fn start(
		self,
		video_config: VideoStreamConfig,
		stream_timeout: u64,
		video_ctx: VideoStreamContext,
		audio_ctx: AudioStreamContext,
		stop: ShutdownManager<SessionShutdownReason>,
	) -> Result<(ActiveSession, watch::Sender<bool>, watch::Sender<bool>), ()> {
		let Self {
			context,
			launched_compositor,
			audio_stream,
			video_stream,
			control_stream,
			hdr_metadata_rx,
		} = self;

		// The ANNOUNCE is the client's own word on its viewport and its codec.
		// When the size differs from the launch (a client that took over a
		// session resumes without one), or the codec takes a larger picture
		// than the H.264 limit the launch was fitted to, the output follows
		// the ANNOUNCE.
		let codec = video_ctx.video_format;
		let launched = launched_compositor.fitted_size(None, context.resolution.0, context.resolution.1);
		let announced = launched_compositor.fitted_size(Some(codec), video_ctx.width, video_ctx.height);
		if announced != launched || video_ctx.fps != context.refresh_rate {
			launched_compositor.relaunch(codec, video_ctx.width, video_ctx.height, video_ctx.fps)?;
		}

		// The compositor reports the *effective* HDR: false when HDR was requested
		// but the GPU fell back to an SDR format.
		let hdr_effective = launched_compositor.hdr();

		// Extract the watch receiver for streams.
		let keys_rx = context.keys.clone_rx().ok_or_else(|| {
			tracing::error!("Session keys not initialized");
		})?;

		// Start video stream — gated, returns VideoStreamHandle.
		let video_handle = video_stream
			.start(video_config, video_ctx, keys_rx.clone(), stop.clone())
			.map_err(|()| tracing::error!("Failed to start video stream"))?;

		// Start audio stream — gated, returns AudioStreamHandle.
		let audio_handle = audio_stream
			.start(audio_ctx, keys_rx)
			.map_err(|()| tracing::error!("Failed to start audio stream"))?;

		// Clone the start triggers for external callers (e.g. bench binary).
		let video_start_tx = video_handle.clone_start_tx();
		let audio_start_tx = audio_handle.clone_start_tx();

		// Keep a handle to the video stream so a resuming client can reset its
		// frame counters (see `ActiveSession::reset_video_stream`).
		let video_handle_for_resume = video_handle.clone();

		// Start control stream — receives both handles.
		let control_ctx = ControlStreamContext::new(&context, hdr_effective);
		control_stream.start(stream_timeout, control_ctx, video_handle, audio_handle, hdr_metadata_rx);

		Ok((
			ActiveSession {
				context,
				video_handle: video_handle_for_resume,
			},
			video_start_tx,
			audio_start_tx,
		))
	}
}

/// Active session state — streams are active.
pub(crate) struct ActiveSession {
	context: SessionContext,
	video_handle: VideoStreamHandle,
}

impl ActiveSession {
	pub(crate) fn context(&self) -> &SessionContext {
		&self.context
	}

	/// Arm a video stream reset (frame counters + forced IDR) for a resuming client.
	/// It fires once the client's first video PING arrives.
	pub(crate) fn reset_video_stream(&self) {
		self.video_handle.request_reset();
	}
}
