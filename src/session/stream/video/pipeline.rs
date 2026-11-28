//! Upstream path: `moonshine-core/src/session/stream/video/pipeline/mod.rs`.
//!
//! Written by us. Upstream encodes with Vulkan Video through `pixelforge`,
//! importing the compositor's DMA-BUFs. Here the host's `EncoderFactory`
//! opens an encoder for the codec the client negotiated. An encoder that
//! imports dma-bufs gets them once this thread has asked the host for them;
//! any other gets the host's CPU readback. Upstream's packetiser takes the
//! encoded bytes unchanged either way.
//!
//! One thread per session, spawned by `VideoStream::start` and gated on the
//! same `start_notify` upstream uses, so the encoder does no work until the
//! client sends its first control message.

use std::sync::Arc;
use std::time::Instant;

use async_shutdown::ShutdownManager;
use tokio::sync::{Notify, broadcast, mpsc, watch};

use super::encoder::{EncoderFactory, EncoderRequest, VideoEncoder};
use super::packetizer::Packetizer;
use super::shard_batch::ShardBatch;
use super::{FrameStats, VideoStreamConfig, VideoStreamContext};
use crate::session::SessionKeysReceiver;
use crate::session::compositor::frame::HdrModeState;
use crate::session::manager::SessionShutdownReason;

/// 90 kHz, the RTP clock Moonlight expects for video.
const RTP_CLOCK_HZ: u64 = 90_000;

pub(super) struct VideoPipeline;

impl VideoPipeline {
	#[allow(clippy::too_many_arguments)]
	pub(super) fn new(
		frame_rx: crate::session::compositor::SharedFrameReceiver,
		dmabuf_wanted: crate::session::compositor::DmabufWanted,
		encoders: Arc<dyn EncoderFactory>,
		config: VideoStreamConfig,
		context: VideoStreamContext,
		keys_rx: SessionKeysReceiver,
		packet_tx: mpsc::Sender<ShardBatch>,
		_idr_tx: broadcast::Sender<()>,
		idr_rx: broadcast::Receiver<()>,
		invalidate_rx: broadcast::Receiver<(u32, u32)>,
		reset_rx: broadcast::Receiver<()>,
		stop: ShutdownManager<SessionShutdownReason>,
		hdr_metadata_tx: watch::Sender<HdrModeState>,
		start_notify: Arc<Notify>,
		stats_tx: broadcast::Sender<FrameStats>,
	) -> Result<(), ()> {
		// SDR only; tell the control stream so it never asks the client to
		// switch its display.
		hdr_metadata_tx.send_replace(HdrModeState::new(false));

		std::thread::Builder::new()
			.name("composer-moonlight-enc".to_string())
			.spawn(move || {
				run(
					frame_rx,
					dmabuf_wanted,
					encoders,
					config,
					context,
					keys_rx,
					packet_tx,
					idr_rx,
					invalidate_rx,
					reset_rx,
					stop,
					start_notify,
					stats_tx,
				);
			})
			.map_err(|e| tracing::error!("Failed to spawn the video encoder thread: {e}"))?;

		Ok(())
	}
}

#[allow(clippy::too_many_arguments)]
fn run(
	frame_rx: crate::session::compositor::SharedFrameReceiver,
	dmabuf_wanted: crate::session::compositor::DmabufWanted,
	encoders: Arc<dyn EncoderFactory>,
	config: VideoStreamConfig,
	context: VideoStreamContext,
	keys_rx: SessionKeysReceiver,
	packet_tx: mpsc::Sender<ShardBatch>,
	mut idr_rx: broadcast::Receiver<()>,
	mut invalidate_rx: broadcast::Receiver<(u32, u32)>,
	mut reset_rx: broadcast::Receiver<()>,
	stop: ShutdownManager<SessionShutdownReason>,
	start_notify: Arc<Notify>,
	stats_tx: broadcast::Sender<FrameStats>,
) {
	let _stop_token = stop.trigger_shutdown_token(SessionShutdownReason::VideoPacketHandlerStopped);
	let _delay_stop = stop.delay_shutdown_token();

	// Wait for the client's first control message, as upstream does.
	{
		let notify = start_notify.clone();
		let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
			Ok(runtime) => runtime,
			Err(e) => {
				tracing::error!("Failed to build the encoder runtime: {e}");
				return;
			},
		};
		let started = runtime.block_on(async {
			tokio::select! {
				_ = notify.notified() => true,
				_ = stop.wait_shutdown_triggered() => false,
			}
		});
		if !started {
			tracing::debug!("Session ended before the client started; not encoding.");
			return;
		}
	}

	// The previous session's encoder releases this once it notices the stop.
	let frame_rx = frame_rx.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

	let mut encoder = match create_encoder(encoders.as_ref(), &context) {
		Ok(encoder) => encoder,
		Err(e) => {
			tracing::error!("{e}");
			return;
		},
	};
	// Cleared again when this thread exits, whatever the reason.
	let dmabuf_wanted = DmabufWantedGuard(dmabuf_wanted);
	if encoder.accepts_dmabuf() {
		tracing::info!("Frames stay on the GPU (dma-buf import).");
		dmabuf_wanted.set(true);
	}

	let mut packetizer = Packetizer::new(context.encrypt_video, keys_rx);
	packetizer.warm_up(config.fec_percentage, context.minimum_fec_packets);

	let mut frame_number = 0u32;
	let mut sequence_number = 0u32;
	let epoch = Instant::now();
	// A summary line every few seconds, so a stalled or slow stream shows up
	// in the log without a client-side overlay.
	let mut summary = StreamSummary::new();

	// The first frame a client sees must be a keyframe.
	encoder.request_keyframe();

	while !stop.is_shutdown_triggered() {
		// A timeout rather than a blocking receive, so a stopped session lets
		// go of the shared receiver even when the compositor sends nothing.
		let frame = match frame_rx.recv_timeout(std::time::Duration::from_millis(100)) {
			Ok(frame) => frame,
			Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
			Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
				tracing::debug!("Compositor closed the frame channel; stopping the encoder.");
				break;
			},
		};

		// A reset means a client reconnected: restart the numbering and send a
		// keyframe, or it decodes into garbage.
		if reset_rx.try_recv().is_ok() {
			frame_number = 0;
			sequence_number = 0;
			encoder.request_keyframe();
		}

		if idr_rx.try_recv().is_ok() {
			encoder.request_keyframe();
		}

		if let Ok((first_lost, _last_lost)) = invalidate_rx.try_recv() {
			encoder.invalidate_reference_frames(u64::from(first_lost));
		}

		let channel_wait = frame.created_at.elapsed();

		let (convert, encode, encoded) = if let Some(dmabuf) = frame.dmabuf.as_ref() {
			let encode_started = Instant::now();
			match encoder.encode_dmabuf(dmabuf) {
				Ok(encoded) => (std::time::Duration::ZERO, encode_started.elapsed(), encoded),
				Err(e) => {
					tracing::warn!("Failed to encode a dma-buf frame ({e}); reading frames back instead.");
					dmabuf_wanted.set(false);
					encoder.request_keyframe();
					continue;
				},
			}
		} else {
			let encode_started = Instant::now();
			match encoder.encode_bgra(&frame) {
				Ok((encoded, convert)) => (convert, encode_started.elapsed().saturating_sub(convert), encoded),
				Err(e) => {
					tracing::error!("Failed to encode a frame: {e}");
					continue;
				},
			}
		};

		if encoded.data.is_empty() {
			continue;
		}

		frame_number += 1;
		let rtp_timestamp = ((epoch.elapsed().as_nanos() as u64 * RTP_CLOCK_HZ) / 1_000_000_000) as u32;
		let latency = channel_wait + convert + encode;

		let packetize_started = Instant::now();
		let batch = packetizer.packetize(
			&encoded.data,
			encoded.is_key_frame,
			context.packet_size,
			context.minimum_fec_packets,
			config.fec_percentage,
			frame_number,
			&mut sequence_number,
			rtp_timestamp,
			latency.as_millis().min(u16::MAX as u128) as u16,
		);
		let packetize = packetize_started.elapsed();

		let Ok(batch) = batch else {
			tracing::warn!("Failed to packetize frame {frame_number}.");
			continue;
		};

		let encoded_bytes = encoded.data.len();
		if packet_tx.blocking_send(batch).is_err() {
			tracing::debug!("Packet handler is gone; stopping the encoder.");
			break;
		}

		summary.record(channel_wait, convert, encode, packetize, encoded_bytes);

		let _ = stats_tx.send(FrameStats {
			channel_wait,
			import: std::time::Duration::ZERO,
			convert,
			submit: encode,
			consumer_queue: std::time::Duration::ZERO,
			encode_wait: std::time::Duration::ZERO,
			packetize,
			send: std::time::Duration::ZERO,
			total: channel_wait + convert + encode + packetize,
			encoded_bytes,
			is_key_frame: encoded.is_key_frame,
		});
	}
}

/// Owns the host's dma-buf flag for the life of the encoder thread, so the
/// host goes back to readbacks as soon as the thread is gone.
struct DmabufWantedGuard(crate::session::compositor::DmabufWanted);

impl DmabufWantedGuard {
	fn set(&self, wanted: bool) {
		self.0.store(wanted, std::sync::atomic::Ordering::Relaxed);
	}
}

impl Drop for DmabufWantedGuard {
	fn drop(&mut self) {
		self.set(false);
	}
}

fn create_encoder(
	encoders: &dyn EncoderFactory,
	context: &VideoStreamContext,
) -> Result<Box<dyn VideoEncoder>, String> {
	encoders.open(EncoderRequest {
		format: context.video_format,
		width: context.width,
		height: context.height,
		fps: context.fps,
		bitrate_bps: context.bitrate as u32,
		max_reference_frames: context.max_reference_frames,
	})
}

/// Rolling per-interval counters behind the periodic log line.
struct StreamSummary {
	since: Instant,
	frames: u32,
	bytes: usize,
	wait: std::time::Duration,
	convert: std::time::Duration,
	encode: std::time::Duration,
	packetize: std::time::Duration,
	/// Render-to-packetized latency per frame, in ms, for the percentiles.
	latencies: Vec<u16>,
}

impl StreamSummary {
	const INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

	fn new() -> Self {
		Self {
			since: Instant::now(),
			frames: 0,
			bytes: 0,
			wait: std::time::Duration::ZERO,
			convert: std::time::Duration::ZERO,
			encode: std::time::Duration::ZERO,
			packetize: std::time::Duration::ZERO,
			latencies: Vec::with_capacity(600),
		}
	}

	fn record(
		&mut self,
		wait: std::time::Duration,
		convert: std::time::Duration,
		encode: std::time::Duration,
		packetize: std::time::Duration,
		bytes: usize,
	) {
		self.frames += 1;
		self.bytes += bytes;
		self.wait += wait;
		let latency = wait + convert + encode + packetize;
		self.latencies
			.push(latency.as_millis().min(u128::from(u16::MAX)) as u16);
		self.convert += convert;
		self.encode += encode;
		self.packetize += packetize;
		let elapsed = self.since.elapsed();
		if elapsed < Self::INTERVAL {
			return;
		}
		let per_frame = |total: std::time::Duration| total.as_secs_f64() * 1000.0 / f64::from(self.frames);
		self.latencies.sort_unstable();
		let percentile = |p: usize| self.latencies[(self.latencies.len() - 1) * p / 100];
		tracing::info!(
			"video: {:.1} fps, {:.1} Mbit/s, per frame wait {:.1} ms, convert {:.1} ms, encode {:.1} ms, packetize {:.1} ms, latency p50 {} ms p99 {} ms",
			f64::from(self.frames) / elapsed.as_secs_f64(),
			(self.bytes as f64 * 8.0) / elapsed.as_secs_f64() / 1e6,
			per_frame(self.wait),
			per_frame(self.convert),
			per_frame(self.encode),
			per_frame(self.packetize),
			percentile(50),
			percentile(99),
		);
		*self = Self::new();
	}
}
