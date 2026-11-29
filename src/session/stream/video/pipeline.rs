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
use tokio::sync::{broadcast, mpsc, watch};

use super::encoder::{EncoderFactory, EncoderRequest, VideoEncoder};
use super::packetizer::Packetizer;
use super::shard_batch::ShardBatch;
use super::{FrameStats, VideoStreamConfig, VideoStreamContext};
use crate::session::SessionKeysReceiver;
use crate::session::compositor::{DMABUF_PIXELS, DMABUF_UNDECIDED, DMABUF_WANTED, frame::HdrModeState};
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
		packet_tx: mpsc::Sender<(u32, ShardBatch)>,
		_idr_tx: broadcast::Sender<()>,
		idr_rx: broadcast::Receiver<()>,
		invalidate_rx: broadcast::Receiver<(u32, u32)>,
		reset_rx: broadcast::Receiver<u32>,
		loss: Arc<super::link::LossReports>,
		stop: ShutdownManager<SessionShutdownReason>,
		hdr_metadata_tx: watch::Sender<HdrModeState>,
		start_rx: watch::Receiver<bool>,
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
					loss,
					stop,
					start_rx,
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
	packet_tx: mpsc::Sender<(u32, ShardBatch)>,
	mut idr_rx: broadcast::Receiver<()>,
	mut invalidate_rx: broadcast::Receiver<(u32, u32)>,
	mut reset_rx: broadcast::Receiver<u32>,
	loss: Arc<super::link::LossReports>,
	stop: ShutdownManager<SessionShutdownReason>,
	mut start_rx: watch::Receiver<bool>,
	stats_tx: broadcast::Sender<FrameStats>,
) {
	let _stop_token = stop.trigger_shutdown_token(SessionShutdownReason::VideoPacketHandlerStopped);
	let _delay_stop = stop.delay_shutdown_token();

	// Wait for the client's first control message, as upstream does.
	{
		let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
			Ok(runtime) => runtime,
			Err(e) => {
				tracing::error!("Failed to build the encoder runtime: {e}");
				return;
			},
		};
		let started = runtime.block_on(async {
			tokio::select! {
				res = start_rx.wait_for(|&started| started) => res.is_ok(),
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
		dmabuf_wanted.set(DMABUF_WANTED);
	} else {
		dmabuf_wanted.set(DMABUF_PIXELS);
	}

	let mut packetizer = Packetizer::new(context.encrypt_video, keys_rx);
	packetizer.warm_up(config.fec_percentage, context.minimum_fec_packets);

	let mut frame_number = 0u32;
	let mut sequence_number = 0u32;
	let mut reset_epoch = 0u32;
	let epoch = Instant::now();
	// A summary line every few seconds, so a stalled or slow stream shows up
	// in the log without a client-side overlay.
	let mut summary = StreamSummary::new();

	// The first frame a client sees must be a keyframe.
	encoder.request_keyframe();
	// A key frame has been asked of the encoder and has not come out yet.
	let mut key_frame_due = true;
	let mut key_quantiser = super::link::KeyFrameQuantiser::default();
	let mut still = super::link::StillPicture::default();
	let mut soft = super::link::SoftPicture::new(Instant::now());
	let mut coded_soft = false;

	let mut link = super::link::LinkFollower::new(
		fitted_bitrate(encoders.as_ref(), &context),
		config.fec_percentage,
		// More parity for a link that loses packets and takes the bitrate.
		std::env::var_os("COMPOSER_MOONLIGHT_NO_PARITY_STEPS").is_none(),
		Instant::now(),
	);

	let mut key_frame_owed = false;
	let mut last_key_frame: Option<Instant> = None;

	'frames: while !stop.is_shutdown_triggered() {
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
		let mut pending_reset = None;
		loop {
			match reset_rx.try_recv() {
				Ok(epoch) => pending_reset = Some(epoch),
				// The newest epoch is still queued; the next try_recv returns it.
				Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
				Err(broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed) => break,
			}
		}
		if let Some(epoch) = pending_reset {
			frame_number = 0;
			sequence_number = 0;
			reset_epoch = epoch;
			encoder.request_keyframe();
			key_frame_due = true;
		}

		match idr_rx.try_recv() {
			Ok(()) | Err(broadcast::error::TryRecvError::Lagged(_)) => {
				summary.key_frames_asked += 1;
				link.key_frame_asked();
				key_frame_owed = true;
			},
			Err(broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed) => {},
		}
		// One key frame at a time: the request that follows a key frame at
		// once is for the same loss, and is answered when the last has had
		// time to arrive.
		if key_frame_owed && last_key_frame.is_none_or(|sent: Instant| sent.elapsed() >= super::link::KEY_FRAME_GAP) {
			key_frame_owed = false;
			encoder.request_keyframe();
			key_frame_due = true;
		}

		// Every report since the last frame: the oldest lost frame is the
		// one the encoder goes back past.
		let mut first_lost = None;
		loop {
			match invalidate_rx.try_recv() {
				Ok((first, _last)) => {
					first_lost = Some(first_lost.map_or(first, |earliest: u32| earliest.min(first)));
				},
				Err(broadcast::error::TryRecvError::Lagged(_)) => {
					first_lost = Some(0);
				},
				Err(broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed) => break,
			}
		}
		if let Some(first_lost) = first_lost {
			encoder.invalidate_reference_frames(u64::from(first_lost));
			summary.invalidations += 1;
		}

		let heard = loss.take();
		if heard.reports > 0 {
			tracing::debug!(
				target: "composer::moonlight",
				blocks = heard.reports,
				lost_packets = heard.lost_packets,
				lost_frames = heard.lost_frames,
				"moonlight client reported loss"
			);
		}
		if let Some(change) = link.poll(Instant::now(), heard) {
			// Under composer's name: this is what a session's log is read
			// for, and the default filter keeps this crate to warnings.
			tracing::info!(
				target: "composer::moonlight",
				"moonlight link: the client {}lost {} of {} packets and {} of {} frames, round trip {} ms (shortest {}); bitrate {:.1} Mbit/s, {}% parity",
				if change.silent { "said nothing for 2 s and " } else { "" },
				change.lost,
				change.sent,
				change.lost_frames,
				change.frames,
				change.round_trip_ms,
				change.shortest_round_trip_ms,
				f64::from(change.bitrate_bps) / 1e6,
				change.parity_percent
			);
			encoder.set_bitrate_ceiling(change.bitrate_bps);
			loss.set_pace(link.pace_bps());
		}

		// Held under what the client asked for, the stream leaves out the
		// frames that would not fit. The compositor sends a still picture's
		// last frame again, so the one left out is not the last word.
		if !link.may_send(Instant::now()) {
			summary.left_out += 1;
			soft.left_out();
			continue;
		}
		// Nor is a frame coded while the sender still has frames to send:
		// what waits there is latency nothing else sees. The encoder was
		// never behind while 128 frames could queue for a sender that was.
		let queued = packet_tx.max_capacity() - packet_tx.capacity();
		summary.most_queued = summary.most_queued.max(queued);
		if queued > MOST_QUEUED_FRAMES {
			summary.left_out += 1;
			soft.left_out();
			continue;
		}

		let channel_wait = frame.created_at.elapsed();

		// Held under what the client asked for with frames left out, the
		// picture is coded soft until it stops (`SoftPicture`), where the
		// encoder can.
		let want_soft =
			frame.dmabuf.is_some() && soft.frame(frame.repeat, link.held(), link.allowance(), Instant::now());
		if want_soft != coded_soft {
			coded_soft = encoder.set_soft(want_soft) && want_soft;
		}
		summary.soft += u32::from(coded_soft);

		// A key frame is coded at a quantiser of its own, for its size
		// (`KeyFrameQuantiser`). An encoder that cannot leaves it to its
		// rate control.
		let key_frame_target = super::link::KeyFrameQuantiser::target_bytes(link.bitrate_bps());
		let mut key_frame_quantiser = key_quantiser.quantiser(key_frame_target);
		let key_frame_held = key_frame_due && encoder.set_refresh_quality(Some(key_frame_quantiser));
		// A picture that has stopped changing is made finer in steps
		// (`StillPicture`), where the encoder can.
		let still_step = if frame.repeat && !key_frame_due {
			still
				.repeat(link.bitrate_bps(), Instant::now())
				.filter(|quantiser| encoder.set_refresh_quality(Some(*quantiser)))
		} else {
			None
		};
		let held = key_frame_held || still_step.is_some();

		let mut coded_again = false;
		let (convert, encode, encoded) = loop {
			let coded = if let Some(dmabuf) = frame.dmabuf.as_ref() {
				let encode_started = Instant::now();
				match encoder.encode_dmabuf(dmabuf) {
					Ok(encoded) => (std::time::Duration::ZERO, encode_started.elapsed(), encoded),
					Err(e) => {
						tracing::warn!("Failed to encode a dma-buf frame ({e}); reading frames back instead.");
						dmabuf_wanted.set(DMABUF_PIXELS);
						if held {
							encoder.set_refresh_quality(None);
						}
						encoder.request_keyframe();
						key_frame_due = true;
						continue 'frames;
					},
				}
			} else {
				let encode_started = Instant::now();
				match encoder.encode_bgra(&frame) {
					Ok((encoded, convert)) => (convert, encode_started.elapsed().saturating_sub(convert), encoded),
					Err(e) => {
						tracing::error!("Failed to encode a frame: {e}");
						if held {
							encoder.set_refresh_quality(None);
						}
						continue 'frames;
					},
				}
			};
			// A key frame is coded at what the last one says, and the last
			// one may have been of an empty desktop: the first key frame of
			// a scroll came out at 328 and 332 kB against 150, in the
			// seconds a link held to 5 Mbit/s was being found out. One that
			// is over twice its size is not sent. It is coded again, as a
			// key frame, at what its own size says.
			let bytes = coded.2.data.len();
			if key_frame_held
				&& !coded_again
				&& coded.2.is_key_frame
				&& bytes > key_frame_target * 2
				&& key_frame_quantiser < 51
			{
				coded_again = true;
				key_quantiser.learn(key_frame_quantiser, bytes);
				key_frame_quantiser = key_quantiser.quantiser(key_frame_target);
				encoder.request_keyframe();
				encoder.set_refresh_quality(Some(key_frame_quantiser));
				summary.key_frames_coded_again += 1;
				continue;
			}
			break coded;
		};
		if held {
			encoder.set_refresh_quality(None);
		}

		if encoded.data.is_empty() {
			continue;
		}
		match still_step {
			Some(quantiser) => still.refined(quantiser, encoded.data.len(), link.bitrate_bps(), Instant::now()),
			None if !frame.repeat || encoded.is_key_frame => still.content(encoder.quality()),
			None => {},
		}
		if encoded.is_key_frame {
			key_frame_due = false;
			if key_frame_held {
				key_quantiser.learn(key_frame_quantiser, encoded.data.len());
			}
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
			link.parity_percent(),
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
		let packets = batch.shard_count() as u32;
		link.bytes_sent(batch.as_bytes().len());
		if coded_soft {
			soft.sent(batch.as_bytes().len());
		}
		if packet_tx.blocking_send((reset_epoch, batch)).is_err() {
			tracing::debug!("Packet handler is gone; stopping the encoder.");
			break;
		}
		link.packets_sent(packets);

		summary.packets += packets;
		summary.key_frames += u32::from(encoded.is_key_frame);
		if encoded.is_key_frame {
			last_key_frame = Some(Instant::now());
			summary.largest_key_frame = summary.largest_key_frame.max(encoded_bytes);
		}
		summary.largest = summary.largest.max(encoded_bytes);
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
/// host goes back to undecided as soon as the thread is gone.
struct DmabufWantedGuard(crate::session::compositor::DmabufWanted);

impl DmabufWantedGuard {
	fn set(&self, state: u8) {
		self.0.store(state, std::sync::atomic::Ordering::Relaxed);
	}
}

impl Drop for DmabufWantedGuard {
	fn drop(&mut self) {
		self.set(DMABUF_UNDECIDED);
	}
}

/// The bitrate the client asked for, fitted to the stream cap as the
/// encoder's is.
fn fitted_bitrate(encoders: &dyn EncoderFactory, context: &VideoStreamContext) -> u32 {
	encoders.fit_bitrate(
		context.video_format,
		context.bitrate as u32,
		context.width,
		context.height,
	)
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

/// How many frames may wait for the sender when another is coded.
const MOST_QUEUED_FRAMES: usize = 2;

/// Rolling per-interval counters behind the periodic log line.
struct StreamSummary {
	since: Instant,
	frames: u32,
	bytes: usize,
	/// Packets on the wire, parity included.
	packets: u32,
	key_frames: u32,
	/// The largest frame, in bytes before it was packed, and the largest
	/// key frame.
	largest: usize,
	largest_key_frame: usize,
	/// Times the client asked for a key frame, and times it named frames
	/// it could not decode.
	key_frames_asked: u32,
	invalidations: u32,
	/// Frames not coded because the stream is held under what was asked.
	left_out: u32,
	/// Frames coded soft.
	soft: u32,
	/// Key frames that came out over twice their size and were coded again.
	key_frames_coded_again: u32,
	/// The most frames that waited for the sender when one was to be coded.
	most_queued: usize,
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
			packets: 0,
			key_frames: 0,
			largest: 0,
			largest_key_frame: 0,
			key_frames_asked: 0,
			invalidations: 0,
			left_out: 0,
			soft: 0,
			key_frames_coded_again: 0,
			most_queued: 0,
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
		// Under composer's name, as the link's lines are: the default
		// filter keeps this crate to warnings.
		tracing::debug!(
			target: "composer::moonlight",
			"moonlight video: {} packets, {} key frames (largest {} kB, {} coded again), largest frame {} kB, the client asked for a key frame {} times and named lost frames {} times, {} frames left out and {} coded soft, up to {} waiting to be sent",
			self.packets,
			self.key_frames,
			self.largest_key_frame / 1000,
			self.key_frames_coded_again,
			self.largest / 1000,
			self.key_frames_asked,
			self.invalidations,
			self.left_out,
			self.soft,
			self.most_queued,
		);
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
