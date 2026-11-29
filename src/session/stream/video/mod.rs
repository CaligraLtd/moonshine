use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_shutdown::ShutdownManager;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc, watch};

use crate::session::SessionKeysReceiver;
use crate::session::compositor::frame::HdrModeState;
use crate::session::manager::SessionShutdownReason;

pub mod encoder;
mod gso_socket;
mod link;
mod packetizer;
mod pipeline;
mod shard_batch;
use gso_socket::UdpGsoSocket;
use pipeline::VideoPipeline;
use shard_batch::ShardBatch;

/// Configuration for the video stream.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct VideoStreamConfig {
	/// Port to use for streaming video data.
	pub port: u16,

	/// What percentage of data packets should be parity packets.
	pub fec_percentage: u8,

	/// Whether to enable video stream encryption (AES-128-GCM).
	#[serde(default)]
	pub encrypt: bool,

	/// Whether to emit a WARN log when a single frame takes longer to encode and
	/// packetize than the frame budget.
	#[serde(default)]
	pub log_frame_spikes: bool,

	/// Size of the video socket's send buffer, in bytes.
	///
	/// Data in the send buffer has already left the pipeline, so it isn't
	/// covered by its frame dropping: when the host's own uplink is slower
	/// than the bitrate, up to this much video can queue in the kernel. The
	/// buffer only fills when that uplink is the bottleneck.
	///
	/// `0` sizes it to fit a keyframe burst (about eight average frames at the
	/// stream's bitrate and frame rate), keeping a larger host default. A
	/// non-zero value sets the size exactly, even below the host default: a
	/// smaller buffer lowers the worst-case queueing, at the cost of keyframes
	/// waiting for the socket to drain. The kernel caps it at
	/// `net.core.wmem_max`.
	#[serde(default)]
	pub send_buffer_size: usize,
}

impl Default for VideoStreamConfig {
	fn default() -> Self {
		Self {
			port: 47998,
			fec_percentage: 20,
			encrypt: false,
			log_frame_spikes: false,
			send_buffer_size: 0,
		}
	}
}

/// The video bitrate that keeps a stream within `configured` bits per second,
/// as Sunshine computes it from `x-ml-video.configuredBitrateKbps` in
/// `cmd_announce()` (src/rtsp.cpp): take off the FEC parity (unless over 80%),
/// then the audio bitrate (at most a fifth of what's left), then 500 kb/s for
/// packet headers and control traffic (at most a tenth). The caps stop a low
/// bitrate from leaving almost nothing for video.
pub fn video_bitrate_within(configured: usize, fec_percentage: u8, audio_bitrate: usize) -> usize {
	let mut bitrate = configured as u64;
	if fec_percentage <= 80 {
		bitrate = bitrate * (100 - u64::from(fec_percentage)) / 100;
	}
	bitrate -= (audio_bitrate as u64).min(bitrate / 5);
	bitrate -= 500_000.min(bitrate / 10);
	bitrate as usize
}

/// Average frames a keyframe burst spans, FEC included, for sizing the
/// socket's send buffer when `send_buffer_size` is automatic.
const KEYFRAME_BURST_FRAMES: usize = 8;

/// Send buffer size that fits a keyframe burst at `bitrate` (bits per second)
/// and `fps`.
fn keyframe_burst_bytes(bitrate: usize, fps: u32) -> usize {
	let fps = usize::try_from(fps.max(1)).unwrap_or(usize::MAX);
	bitrate / 8 / fps * KEYFRAME_BURST_FRAMES
}

/// Per-frame encoding statistics emitted by the video pipeline.
///
/// Sent via `broadcast` channel, receivable through `SessionManager::bench_stats_receiver()`.
#[derive(Clone, Debug)]
pub struct FrameStats {
	/// Time the frame spent waiting in the compositor's output channel.
	pub channel_wait: std::time::Duration,
	/// Time spent importing the DMA-BUF into Vulkan.
	pub import: std::time::Duration,
	/// Time spent on GPU color conversion.
	pub convert: std::time::Duration,
	/// Time spent submitting the frame to the asynchronous encoder.
	pub submit: std::time::Duration,
	/// Time between submit completion and the packet consumer awaiting the encode future.
	pub consumer_queue: std::time::Duration,
	/// Time from submit completion until the asynchronous encode/readback future has resolved.
	pub encode_wait: std::time::Duration,
	/// Time spent packetizing the encoded data.
	pub packetize: std::time::Duration,
	/// Time spent sending the packets over the channel.
	pub send: std::time::Duration,
	/// Total end-to-end latency for this frame.
	pub total: std::time::Duration,
	/// Number of bytes encoded for this frame.
	pub encoded_bytes: usize,
	/// Whether this frame is a key (IDR) frame.
	pub is_key_frame: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VideoFormat {
	#[default]
	H264,
	Hevc,
	Av1,
}

impl TryFrom<u32> for VideoFormat {
	type Error = ();

	fn try_from(value: u32) -> Result<Self, Self::Error> {
		match value {
			0 => Ok(Self::H264),
			1 => Ok(Self::Hevc),
			2 => Ok(Self::Av1),
			_ => Err(()),
		}
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VideoDynamicRange {
	#[default]
	Sdr,
	Hdr,
}

impl TryFrom<u32> for VideoDynamicRange {
	type Error = ();

	fn try_from(value: u32) -> Result<Self, Self::Error> {
		match value {
			0 => Ok(Self::Sdr),
			1 => Ok(Self::Hdr),
			_ => Err(()),
		}
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VideoChromaSampling {
	#[default]
	Yuv420,
	Yuv444,
}

impl TryFrom<u32> for VideoChromaSampling {
	type Error = ();

	fn try_from(value: u32) -> Result<Self, Self::Error> {
		match value {
			0 => Ok(Self::Yuv420),
			1 => Ok(Self::Yuv444),
			_ => Err(()),
		}
	}
}

#[derive(Clone, Debug, Default)]
pub struct VideoStreamContext {
	/// Width of the video stream in pixels.
	pub width: u32,

	/// Height of the video stream in pixels.
	pub height: u32,

	/// Frames per second of the video stream.
	pub fps: u32,

	/// Size of each encoded packet in bytes.
	pub packet_size: usize,

	/// Target bitrate for the video stream in bits per second.
	pub bitrate: usize,

	/// Minimum number of FEC packets to include for each frame.
	pub minimum_fec_packets: u32,

	/// Whether to apply QoS markings to video stream packets.
	pub qos: bool,

	/// Video format to use for encoding the stream.
	pub video_format: VideoFormat,

	/// Dynamic range of the video stream.
	pub dynamic_range: VideoDynamicRange,

	/// Chroma sampling type for the video stream.
	pub chroma_sampling_type: VideoChromaSampling,

	/// Maximum number of reference frames for the video encoder.
	pub max_reference_frames: u32,

	/// Whether the client asked for full-range (0-255) rather than
	/// limited-range (16-235) luma.
	pub full_range: bool,

	/// Whether the client has enabled video encryption.
	pub encrypt_video: bool,
}

/// Handle returned by `VideoStream::start` that gates the pipeline and packet handler.
///
/// The pipeline and packet handler are spawned immediately but wait on a watch
/// channel until `trigger()` is called on `StartB`.
#[derive(Clone)]
pub(crate) struct VideoStreamHandle {
	start_tx: watch::Sender<bool>,
	idr_tx: broadcast::Sender<()>,
	/// Reference frame invalidation requests, carrying the inclusive
	/// `[first, last]` client frame-index range the client could not decode.
	invalidate_tx: broadcast::Sender<(u32, u32)>,
	/// Set by a resume; the packet handler fires the reset on the client's next PING.
	resume_pending: Arc<AtomicBool>,
	/// What the client's loss reports add up to, for the encoder thread.
	loss: Arc<link::LossReports>,
}

impl VideoStreamHandle {
	/// Signal the video pipeline and packet handler to begin processing.
	pub fn trigger(&self) {
		let _ = self.start_tx.send(true);
	}

	/// The client's report of one block of a frame that lost packets:
	/// `missing` of those that had arrived were skipped, and the block was
	/// rebuilt from parity or given up on.
	pub fn loss_report(&self, missing: u16, rebuilt: bool) {
		self.loss.report(missing, rebuilt);
	}

	/// The client's periodic ping came in.
	pub fn client_ping(&self, round_trip_ms: u32) {
		self.loss.ping(round_trip_ms);
	}

	/// Request an IDR (key) frame from the encoder.
	pub fn request_idr_frame(&self) {
		let _ = self.idr_tx.send(());
	}

	/// Request reference frame invalidation for the inclusive client frame-index
	/// range `[first, last]` the client reported it could not decode.
	///
	/// The encoder drops the affected references and recovers by predicting from
	/// a surviving reference where possible, falling back to an IDR only when no
	/// reference survives — much cheaper than always re-sending a keyframe.
	pub fn invalidate_reference_frames(&self, first: u32, last: u32) {
		let _ = self.invalidate_tx.send((first, last));
	}

	/// Reset the stream's frame/sequence counters for a resuming client.
	///
	/// Called when a client reconnects to an already-running session. The pipeline
	/// keeps incrementing `frame_number` for the lifetime of the session, but a fresh
	/// Moonlight session expects frame numbers to start at 1; without a reset it counts
	/// the jump as massive frame loss and reports a poor connection. This also forces an
	/// IDR so the resumed client has a decodable starting frame.
	///
	/// The reset waits for the client's next PING: a reconnecting client usually arrives
	/// from a new UDP port, and firing immediately would send the IDR to the old address.
	pub fn request_reset(&self) {
		self.resume_pending.store(true, Ordering::Relaxed);
	}

	/// Clone the start trigger for external callers (e.g. bench binary).
	pub fn clone_start_tx(&self) -> watch::Sender<bool> {
		self.start_tx.clone()
	}
}

pub(crate) struct VideoStream {
	socket: UdpGsoSocket,
	frame_rx: crate::session::compositor::SharedFrameReceiver,
	dmabuf_wanted: crate::session::compositor::DmabufWanted,
	encoders: Arc<dyn encoder::EncoderFactory>,
	expected_peer: Arc<std::sync::Mutex<Option<SocketAddr>>>,
	hdr_metadata_tx: watch::Sender<HdrModeState>,
	stats_tx: tokio::sync::broadcast::Sender<FrameStats>,
}

impl VideoStream {
	#[allow(clippy::too_many_arguments)]
	pub async fn new(
		config: VideoStreamConfig,
		address: String,
		frame_rx: crate::session::compositor::SharedFrameReceiver,
		dmabuf_wanted: crate::session::compositor::DmabufWanted,
		encoders: Arc<dyn encoder::EncoderFactory>,
		expected_peer: Arc<std::sync::Mutex<Option<SocketAddr>>>,
		hdr_metadata_tx: watch::Sender<HdrModeState>,
		_stop: ShutdownManager<SessionShutdownReason>,
		stats_tx: tokio::sync::broadcast::Sender<FrameStats>,
	) -> Result<Self, ()> {
		tracing::debug!("Initializing video stream.");

		let socket = UdpGsoSocket::new(&address, config.port).await?;

		tracing::debug!(
			"Listening for video messages on {}",
			socket
				.local_addr()
				.map_err(|e| tracing::warn!("Failed to get local address associated with video socket: {e}"))?
		);

		Ok(Self {
			socket,
			frame_rx,
			dmabuf_wanted,
			encoders,
			expected_peer,
			hdr_metadata_tx,
			stats_tx,
		})
	}

	#[allow(clippy::too_many_arguments)]
	pub fn start(
		self,
		config: VideoStreamConfig,
		context: VideoStreamContext,
		keys_rx: SessionKeysReceiver,
		stop: ShutdownManager<SessionShutdownReason>,
	) -> Result<VideoStreamHandle, ()> {
		let Self {
			socket,
			frame_rx,
			dmabuf_wanted,
			encoders,
			expected_peer,
			hdr_metadata_tx,
			stats_tx,
		} = self;

		// Apply QoS to UDP socket.
		if context.qos {
			let _ = socket.set_tos_v4(160);
		}

		// Room for a keyframe burst, which is several times the average frame,
		// unless configured otherwise.
		if config.send_buffer_size == 0 {
			socket.grow_send_buffer(keyframe_burst_bytes(context.bitrate, context.fps));
		} else {
			socket.set_send_buffer(config.send_buffer_size);
		}

		// Gate for pipeline + packet handler.
		let (start_tx, start_rx) = watch::channel(false);

		// IDR broadcast channel.
		let (idr_tx, _idr_rx) = broadcast::channel(1);

		// Reference frame invalidation broadcast channel. Sized for a small burst
		// of loss reports; the encode loop drains all pending each iteration.
		let (invalidate_tx, _invalidate_rx) = broadcast::channel(16);

		// Stream-reset broadcast channel (client reconnect/resume).
		let (reset_tx, _reset_rx) = broadcast::channel(1);
		let resume_pending = Arc::new(AtomicBool::new(false));

		// Packet channel, each batch tagged with the reset epoch it was packetized in.
		let (packet_tx, packet_rx) = mpsc::channel::<(u32, ShardBatch)>(128);

		let loss = Arc::new(link::LossReports::default());

		// Spawn packet handler — gated behind start_rx.
		spawn_handle_video_packets(
			packet_rx,
			socket,
			loss.clone(),
			expected_peer,
			start_rx.clone(),
			reset_tx.clone(),
			resume_pending.clone(),
			stop.clone(),
		);

		// Spawn pipeline thread — gated behind start_rx.
		VideoPipeline::new(
			frame_rx,
			dmabuf_wanted,
			encoders,
			config,
			context,
			keys_rx,
			packet_tx,
			idr_tx.clone(),
			idr_tx.subscribe(),
			invalidate_tx.subscribe(),
			reset_tx.subscribe(),
			loss.clone(),
			stop.clone(),
			hdr_metadata_tx,
			start_rx,
			stats_tx,
		)
		.map_err(|()| tracing::error!("Failed to create video pipeline"))?;

		Ok(VideoStreamHandle {
			start_tx,
			idr_tx,
			invalidate_tx,
			resume_pending,
			loss,
		})
	}
}

#[allow(clippy::too_many_arguments)]
fn spawn_handle_video_packets(
	mut packet_rx: mpsc::Receiver<(u32, ShardBatch)>,
	socket: UdpGsoSocket,
	link: Arc<link::LossReports>,
	expected_peer: Arc<std::sync::Mutex<Option<SocketAddr>>>,
	mut start_rx: watch::Receiver<bool>,
	reset_tx: broadcast::Sender<u32>,
	resume_pending: Arc<AtomicBool>,
	stop_session_manager: ShutdownManager<SessionShutdownReason>,
) {
	// Acquire the delay token synchronously before spawning so
	// `wait_shutdown_complete` cannot return while the task still owns the
	// bound UDP 47998 socket.
	let delay_stop = stop_session_manager.delay_shutdown_token();
	tokio::spawn(async move {
		// Trigger session shutdown if we exit unexpectedly, and delay shutdown
		// until the socket is dropped.
		let _stop_token = stop_session_manager.trigger_shutdown_token(SessionShutdownReason::VideoPacketHandlerStopped);
		let Ok(delay_stop) = delay_stop else {
			drop(socket);
			return;
		};

		let started = matches!(
			stop_session_manager
				.wrap_cancel(start_rx.wait_for(|&started| started))
				.await,
			Ok(Ok(_))
		);
		if !started {
			tracing::debug!("Video packet stream stopped before start.");
			drop(socket);
			drop(delay_stop);
			return;
		}

		let mut buf = [0; 1024];
		let mut client_address = None;
		// Epoch of the last reset fired; batches packetized before it have old counters.
		let mut reset_epoch = 0u32;
		// Rate-limits the GSO-fallback warning.
		let mut last_send_warn: Option<std::time::Instant> = None;

		while !stop_session_manager.is_shutdown_triggered() {
			tokio::select! {
				batch = stop_session_manager.wrap_cancel(packet_rx.recv()) => {
					match batch {
						Ok(Some((epoch, batch))) => {
							if let Some(addr) = client_address {
								// Frames from before a resume's reset would reach the new client
								// with old frame numbers, making it drop the reset frames as stale.
								if epoch < reset_epoch || batch.shard_count() == 0 {
									continue;
								}

								// Sends are wrapped in wrap_cancel so a socket that
								// stops draining cannot block session shutdown.
								match stop_session_manager
									.wrap_cancel(socket.send_batch(&batch, addr, link.pace()))
									.await
								{
									Ok(failed_chunks) => {
										if failed_chunks > 0
											&& last_send_warn
												.is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(1))
										{
											tracing::warn!(
												"GSO send failed for {failed_chunks} chunk(s), sent per-shard instead"
											);
											last_send_warn = Some(std::time::Instant::now());
										}
									},
									Err(_) => break,
								}
							}
						},
						Ok(None) => {
							tracing::debug!("Video packet channel closed.");
							break;
						},
						Err(_) => break,
					}
				},

				message = stop_session_manager.wrap_cancel(socket.recv_from(&mut buf)) => {
					let (len, address) = match message {
						Ok(Ok((len, address))) => (len, address),
						Ok(Err(e)) => {
							tracing::warn!("Failed to receive message: {e}");
							break;
						},
						Err(_) => break,
					};

					if &buf[..len] == b"PING" {
						let expected = *expected_peer.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
						if !crate::peer_ip_matches(address, expected) {
							tracing::warn!("Ignored video stream PING from unexpected peer {address}.");
							continue;
						}
						tracing::trace!("Received video stream PING message from {address}.");
						client_address = Some(address);

						// Fire a resume's reset now that frames reach the client's current address.
						if resume_pending.swap(false, Ordering::Relaxed) {
							tracing::info!("Resumed client address is {address}, resetting video stream.");
							reset_epoch += 1;
							let _ = reset_tx.send(reset_epoch);
						}
					} else {
						tracing::warn!("Received unknown message on video stream of length {len}.");
					}
				},
			}
		}

		tracing::debug!("Video packet stream stopped.");
		// Release UDP 47998 before releasing the shutdown delay token so an
		// immediate reconnect or `/resume` takeover does not hit EADDRINUSE.
		drop(socket);
		drop(delay_stop);
	});
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn keyframe_burst_scales_with_frame_size() {
		// 80 Mbps at 60 fps: ~166 KB average frames.
		assert_eq!(keyframe_burst_bytes(80_000_000, 60), 166_666 * KEYFRAME_BURST_FRAMES);
		// Doubling the frame rate halves the frames, and the burst.
		assert_eq!(keyframe_burst_bytes(80_000_000, 120), 83_333 * KEYFRAME_BURST_FRAMES);
		// A zero frame rate doesn't divide by zero.
		assert_eq!(keyframe_burst_bytes(8_000, 0), 1_000 * KEYFRAME_BURST_FRAMES);
	}

	#[test]
	fn video_bitrate_leaves_room_for_the_overhead() {
		// 20 Mb/s with 20% FEC and 512 kb/s audio: 16 Mb/s, less the audio and 500 kb/s.
		assert_eq!(video_bitrate_within(20_000_000, 20, 512_000), 14_988_000);
		// At 1 Mb/s the caps keep most of the bitrate for video.
		assert_eq!(video_bitrate_within(1_000_000, 20, 512_000), 576_000);
		// FEC over 80% is not taken off.
		assert_eq!(video_bitrate_within(20_000_000, 90, 512_000), 18_988_000);
		let largest = u32::MAX as usize;
		assert!(video_bitrate_within(largest, 0, 0) < largest);
	}
}
