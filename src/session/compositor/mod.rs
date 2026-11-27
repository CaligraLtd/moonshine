//! Upstream path: `moonshine-core/src/session/compositor/mod.rs`.
//!
//! Written by us. Upstream embeds a Smithay compositor here and hands the
//! session state machine a frame receiver and an input sender. Composer is
//! already the compositor, so this presents the same API over channels the
//! host owns: it takes the receiving end of a frame channel and the sending
//! end of an input channel, and does nothing else.
//!
//! The session machinery calls `Compositor::new`, then `launch`, then
//! `LaunchedCompositor::ready`, so those keep their names and shapes.

use std::sync::Arc;

use async_shutdown::ShutdownManager;

use crate::session::manager::SessionShutdownReason;
use crate::session::stream::video::VideoFormat;
use crate::session::stream::video::encoder::EncoderFactory;

pub mod frame;
pub mod input;

use self::frame::ExportedFrame;
use self::input::CompositorInputEvent;

/// What the host must hand over to build a session. Upstream chose a GPU and
/// an XKB layout here; Composer already owns both.
#[derive(Clone, Debug, Default)]
pub struct CompositorConfig {
	/// Whether HDR is offered to clients. Composer streams SDR for now.
	pub hdr: bool,
}

/// The size and rate a client negotiated, handed to the host so it can resize
/// its output before the first frame.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CompositorContext {
	pub width: u32,
	pub height: u32,
	pub refresh_rate: u32,
	pub hdr: bool,
}

impl From<&crate::session::SessionContext> for CompositorContext {
	fn from(context: &crate::session::SessionContext) -> Self {
		Self {
			width: context.resolution.0,
			height: context.resolution.1,
			refresh_rate: context.refresh_rate,
			hdr: context.hdr,
		}
	}
}

/// Reported back once the host has adopted the client's size.
pub(crate) struct CompositorReady {
	/// Whether HDR is actually active. Always false while Composer streams SDR.
	pub hdr: bool,
}

/// The receiving end of the frame channel. Sessions come and go while the
/// host's frame sender lives on, so the receiver is shared and each session's
/// encoder thread holds the lock for as long as it runs.
pub type SharedFrameReceiver = std::sync::Arc<std::sync::Mutex<std::sync::mpsc::Receiver<ExportedFrame>>>;

/// Whether the encoder imports dma-bufs: `0` undecided (before the encoder
/// opens), `1` pixels (software encoder or runtime dma-buf import fallback),
/// `2` dma-bufs.
pub const DMABUF_UNDECIDED: u8 = 0;
pub const DMABUF_PIXELS: u8 = 1;
pub const DMABUF_WANTED: u8 = 2;

pub type DmabufWanted = std::sync::Arc<std::sync::atomic::AtomicU8>;

/// The receiving end of the PCM audio channel from Composer's PipeWire sink.
pub type SharedAudioReceiver = std::sync::Arc<std::sync::Mutex<std::sync::mpsc::Receiver<Vec<u8>>>>;

/// Whether an audio stream is currently consuming PCM chunks. When false, the
/// PipeWire callback skips copying samples into the channel.
pub type AudioWanted = std::sync::Arc<std::sync::atomic::AtomicBool>;

/// Why the host would turn a client away now, when it would: a launch or
/// resume request is answered with it, where the client can show it. Left
/// to the session's start, a refusal reaches the client as a failed RTSP
/// handshake, and Moonlight then says to check the firewall.
pub type LaunchRefusal = std::sync::Arc<std::sync::Mutex<Option<String>>>;

/// The channel ends the session wires into the video, audio and control streams.
pub(crate) struct CompositorHandles {
	pub frame_rx: SharedFrameReceiver,
	pub dmabuf_wanted: DmabufWanted,
	pub audio_rx: SharedAudioReceiver,
	pub audio_wanted: AudioWanted,
	pub input_tx: calloop::channel::Sender<CompositorInputEvent>,
	pub encoders: Arc<dyn EncoderFactory>,
}

/// The host's half of the bridge: frames and PCM go in here; input, session
/// start and session end come out of one calloop channel, so the host inserts
/// it straight into its event loop and sees the events in order.
pub struct CompositorBridge {
	pub frame_tx: std::sync::mpsc::SyncSender<ExportedFrame>,
	pub dmabuf_wanted: DmabufWanted,
	pub audio_tx: std::sync::mpsc::SyncSender<Vec<u8>>,
	pub audio_wanted: AudioWanted,
	pub launch_refusal: LaunchRefusal,
	pub input_rx: calloop::channel::Channel<CompositorInputEvent>,
}

/// Build both halves. The session half goes to `SessionManager::new`; the
/// host keeps the other.
pub fn bridge() -> (SessionBridge, CompositorBridge) {
	// One frame of slack: the compositor never blocks, and the encoder never
	// works on a stale picture when it falls behind.
	let (frame_tx, frame_rx) = std::sync::mpsc::sync_channel(1);
	let (audio_tx, audio_rx) = std::sync::mpsc::sync_channel(32);
	let (input_tx, input_rx) = calloop::channel::channel();
	let dmabuf_wanted = DmabufWanted::default();
	let audio_wanted = AudioWanted::default();
	let launch_refusal = LaunchRefusal::default();
	(
		SessionBridge {
			frame_rx: std::sync::Arc::new(std::sync::Mutex::new(frame_rx)),
			dmabuf_wanted: dmabuf_wanted.clone(),
			audio_rx: std::sync::Arc::new(std::sync::Mutex::new(audio_rx)),
			audio_wanted: audio_wanted.clone(),
			launch_refusal: launch_refusal.clone(),
			input_tx,
		},
		CompositorBridge {
			frame_tx,
			dmabuf_wanted,
			audio_tx,
			audio_wanted,
			launch_refusal,
			input_rx,
		},
	)
}

/// The resize request the host acts on when a client launches a session.
#[derive(Clone, Copy, Debug)]
pub struct CompositorLaunch {
	pub width: u32,
	pub height: u32,
	pub refresh_rate: u32,
}

/// Created per session, before the client has negotiated anything.
pub(crate) struct Compositor {
	context: CompositorContext,
	input_tx: calloop::channel::Sender<CompositorInputEvent>,
	encoders: Arc<dyn EncoderFactory>,
	_stop: ShutdownManager<SessionShutdownReason>,
}

impl Compositor {
	/// Build the session's half of the bridge. The host keeps the other half,
	/// which it received when it constructed the session manager.
	pub(crate) fn new(
		config: CompositorConfig,
		context: CompositorContext,
		stop: ShutdownManager<SessionShutdownReason>,
		bridge: SessionBridge,
		encoders: Arc<dyn EncoderFactory>,
	) -> (Self, CompositorHandles) {
		let SessionBridge {
			frame_rx,
			dmabuf_wanted,
			audio_rx,
			audio_wanted,
			launch_refusal: _,
			input_tx,
		} = bridge;

		let context = CompositorContext {
			hdr: context.hdr && config.hdr,
			..context
		};

		(
			Self {
				context,
				input_tx: input_tx.clone(),
				encoders: encoders.clone(),
				_stop: stop,
			},
			CompositorHandles {
				frame_rx,
				dmabuf_wanted,
				audio_rx,
				audio_wanted,
				input_tx,
				encoders,
			},
		)
	}

	/// Tell the host to adopt the client's size. Upstream started a compositor
	/// thread here and waited for it to come up.
	pub(crate) fn launch(self) -> Result<LaunchedCompositor, ()> {
		let Self {
			context,
			input_tx,
			encoders,
			..
		} = self;

		let launched = LaunchedCompositor {
			ready: CompositorReady { hdr: false },
			input_tx,
			encoders,
		};
		launched.send_launch(None, context.width, context.height, context.refresh_rate)?;
		Ok(launched)
	}
}

/// The host half of the bridge, handed to each session as it is created.
/// Cloning it is cheap: every field is a channel end or an `Arc`.
#[derive(Clone)]
pub struct SessionBridge {
	pub frame_rx: SharedFrameReceiver,
	pub dmabuf_wanted: DmabufWanted,
	pub audio_rx: SharedAudioReceiver,
	pub audio_wanted: AudioWanted,
	pub launch_refusal: LaunchRefusal,
	pub input_tx: calloop::channel::Sender<CompositorInputEvent>,
}

impl SessionBridge {
	/// Tell the host the session is over. Sent by the session manager once
	/// the session has stopped, before a takeover's own launch.
	pub(crate) fn session_ended(&self) {
		let _ = self.input_tx.send(CompositorInputEvent::SessionEnded);
	}
}

pub(crate) struct LaunchedCompositor {
	ready: CompositorReady,
	input_tx: calloop::channel::Sender<CompositorInputEvent>,
	encoders: Arc<dyn EncoderFactory>,
}

impl LaunchedCompositor {
	pub(crate) fn ready(&self) -> &CompositorReady {
		&self.ready
	}

	/// Adopt a different size after launch. A client that takes over a
	/// running session resumes without a `mode`, so its size is first known
	/// from its RTSP ANNOUNCE, and so is the codec, which decides how large
	/// the stream may be.
	pub(crate) fn relaunch(&self, codec: VideoFormat, width: u32, height: u32, refresh_rate: u32) -> Result<(), ()> {
		self.send_launch(Some(codec), width, height, refresh_rate)
	}

	/// Tell the host to adopt a size. The encoders cap the frame size; the
	/// output follows so the picture the client receives is the whole
	/// desktop, only smaller. `codec` is `None` until the client has
	/// negotiated one, and the size is then fitted to H.264, which every
	/// client can fall back to.
	fn send_launch(&self, codec: Option<VideoFormat>, width: u32, height: u32, refresh_rate: u32) -> Result<(), ()> {
		let (width, height) = self.fitted_size(codec, width, height);
		self.input_tx
			.send(CompositorInputEvent::SessionStarted(CompositorLaunch {
				width,
				height,
				refresh_rate,
			}))
			.map_err(|_| tracing::error!("Compositor is gone; cannot launch the session."))
	}

	/// The size a launch for `width` x `height` asks the host for.
	pub(crate) fn fitted_size(&self, codec: Option<VideoFormat>, width: u32, height: u32) -> (u32, u32) {
		self.encoders
			.fit_size(codec.unwrap_or(VideoFormat::H264), width, height)
	}

	pub(crate) fn hdr(&self) -> bool {
		self.ready.hdr
	}
}
