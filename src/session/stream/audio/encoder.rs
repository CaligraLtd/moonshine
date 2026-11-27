//! Upstream path: `moonshine-core/src/session/stream/audio/encoder.rs`.

use std::sync::atomic::Ordering;
use std::time::Duration;

use async_shutdown::ShutdownManager;
use fec_rs::ReedSolomon;
use tokio::sync::{mpsc, watch};

use crate::crypto::encrypt_cbc;
use crate::session::SessionKeysReceiver;
use crate::session::compositor::{AudioWanted, SharedAudioReceiver};
use crate::session::manager::SessionShutdownReason;
use crate::session::stream::audio::OpusStreamConfig;
use crate::session::stream::audio::buffer::{AudioBuffer, CAPTURE_SAMPLE_RATE};

pub(crate) const NR_DATA_SHARDS: usize = 4;
pub(crate) const NR_PARITY_SHARDS: usize = 2;
pub(crate) const RTP_HEADER_SIZE: usize = 12;
pub(crate) const AUDIO_FEC_HEADER_SIZE: usize = 12;
pub(crate) const RTP_PAYLOAD_TYPE_AUDIO: u8 = 97;
pub(crate) const RTP_PAYLOAD_TYPE_FEC: u8 = 127;

/// OpenFEC parity matrix matching moonlight-common-c (`RtpAudioQueue.c`).
pub(crate) const MOONLIGHT_AUDIO_PARITY_MATRIX: [u8; NR_DATA_SHARDS * NR_PARITY_SHARDS] =
	[0x77, 0x40, 0x38, 0x0e, 0xc7, 0xa7, 0x0d, 0x6c];

/// `MAX_PACKET_SIZE` in moonlight-common-c `AudioStream.c` is 1400 bytes for the
/// full UDP datagram. Leave room for RTP (12) + AudioFecHeader (12) + AES-CBC
/// PKCS#7 padding (up to 16) so no data or FEC datagram ever exceeds 1400 bytes.
const MAX_UDP_AUDIO_PACKET_SIZE: usize = 1400;
const MAX_OPUS_PACKET_SIZE: usize = MAX_UDP_AUDIO_PACKET_SIZE - RTP_HEADER_SIZE - AUDIO_FEC_HEADER_SIZE - 16 - 1;
const RECV_POLL_TIMEOUT: Duration = Duration::from_millis(50);

struct AudioWantedGuard(AudioWanted);

impl AudioWantedGuard {
	fn activate(flag: AudioWanted) -> Self {
		flag.store(true, Ordering::Release);
		Self(flag)
	}
}

impl Drop for AudioWantedGuard {
	fn drop(&mut self) {
		self.0.store(false, Ordering::Release);
	}
}

pub(crate) struct AudioPacketizer {
	encoder: opus::MSEncoder,
	fec_encoder: ReedSolomon,
	keys_rx: SessionKeysReceiver,
	encrypt: bool,
	packet_duration_ms: u32,
	frames_per_packet: usize,
	output_channels: usize,
	sequence_number: u16,
	timestamp: u32,
	base_sequence_number: u16,
	base_timestamp: u32,
	encoded_audio: Vec<u8>,
	block_payloads: [Vec<u8>; NR_DATA_SHARDS],
}

impl AudioPacketizer {
	pub(crate) fn new(
		sample_rate: u32,
		packet_duration_ms: u32,
		stream_config: &OpusStreamConfig,
		keys_rx: SessionKeysReceiver,
		encrypt: bool,
	) -> Result<Self, ()> {
		let frames_per_packet = (sample_rate as usize * packet_duration_ms as usize) / 1000;
		if frames_per_packet == 0 {
			tracing::warn!("Invalid audio packet duration: {packet_duration_ms} ms");
			return Err(());
		}

		let mut encoder = opus::MSEncoder::new(
			sample_rate,
			stream_config.streams,
			stream_config.coupled_streams,
			&stream_config.mapping[..stream_config.channels as usize],
			opus::Application::LowDelay,
		)
		.map_err(|e| tracing::warn!("Failed to create audio encoder: {e}"))?;

		// Moonlight's audio FEC queue requires constant-size data shards that fit
		// within its 1400-byte UDP receive buffer after RTP/FEC headers and CBC padding.
		let max_bitrate =
			((MAX_OPUS_PACKET_SIZE as u64) * 8_000 / u64::from(packet_duration_ms)).min(i32::MAX as u64) as u32;
		let bitrate = stream_config.bitrate.min(max_bitrate).max(6_000);
		encoder
			.set_vbr(false)
			.map_err(|e| tracing::warn!("Failed to disable variable bitrate: {e}"))?;
		encoder
			.set_bitrate(opus::Bitrate::Bits(bitrate as i32))
			.map_err(|e| tracing::warn!("Failed to set audio bitrate: {e}"))?;

		let mut fec_encoder = ReedSolomon::new(NR_DATA_SHARDS, NR_PARITY_SHARDS)
			.map_err(|e| tracing::warn!("Failed to create FEC encoder: {e}"))?;
		fec_encoder
			.set_parity_matrix(&MOONLIGHT_AUDIO_PARITY_MATRIX)
			.map_err(|e| tracing::warn!("Failed to configure audio FEC parity matrix: {e}"))?;

		Ok(Self {
			encoder,
			fec_encoder,
			keys_rx,
			encrypt,
			packet_duration_ms,
			frames_per_packet,
			output_channels: stream_config.channels as usize,
			sequence_number: 0,
			timestamp: 0,
			base_sequence_number: 0,
			base_timestamp: 0,
			encoded_audio: vec![0u8; MAX_OPUS_PACKET_SIZE],
			block_payloads: std::array::from_fn(|_| Vec::new()),
		})
	}

	pub(crate) fn frames_per_packet(&self) -> usize {
		self.frames_per_packet
	}

	pub(crate) fn output_channels(&self) -> usize {
		self.output_channels
	}

	/// Encode one PCM frame of `frames_per_packet * output_channels` samples,
	/// appending the data RTP packet and (every 4th packet) 2 FEC parity packets
	/// to `out`.
	pub(crate) fn encode_frame(&mut self, pcm: &[i16], out: &mut Vec<Vec<u8>>) -> Result<(), ()> {
		let encoded_size = match self.encoder.encode(pcm, &mut self.encoded_audio) {
			Ok(size) => size,
			Err(e) => {
				tracing::warn!("Failed to encode audio: {e}");
				let _ = self
					.encoder
					.reset_state()
					.map_err(|e| tracing::warn!("Failed to reset Opus encoder state: {e}"));
				return Err(());
			},
		};

		let seq = self.sequence_number;
		let ts = self.timestamp;

		let payload = if self.encrypt {
			let keys = self.keys_rx.borrow().clone();
			let iv_seq = (keys.remote_input_key_id as u32).wrapping_add(u32::from(seq));
			let mut iv = [0u8; 16];
			iv[0..4].copy_from_slice(&iv_seq.to_be_bytes());
			match encrypt_cbc(&self.encoded_audio[..encoded_size], &keys.remote_input_key, &iv) {
				Ok(ciphertext) => ciphertext,
				Err(e) => {
					tracing::warn!("Failed to encrypt audio: {e}");
					return Err(());
				},
			}
		} else {
			self.encoded_audio[..encoded_size].to_vec()
		};

		let mut data_packet = Vec::with_capacity(RTP_HEADER_SIZE + payload.len());
		write_rtp_header(&mut data_packet, RTP_PAYLOAD_TYPE_AUDIO, seq, ts);
		data_packet.extend_from_slice(&payload);
		out.push(data_packet);

		let slot = usize::from(seq) % NR_DATA_SHARDS;
		if slot == 0 {
			self.base_sequence_number = seq;
			self.base_timestamp = ts;
		}
		self.block_payloads[slot] = payload;

		self.sequence_number = self.sequence_number.wrapping_add(1);
		self.timestamp = self.timestamp.wrapping_add(self.packet_duration_ms);

		if slot == NR_DATA_SHARDS - 1 {
			self.emit_parity_packets(out);
		}

		Ok(())
	}

	fn emit_parity_packets(&mut self, out: &mut Vec<Vec<u8>>) {
		let block_len = self.block_payloads[0].len();
		if block_len == 0 || self.block_payloads.iter().any(|p| p.len() != block_len) {
			tracing::warn!(
				"Skipping audio FEC block at seq {}: non-uniform shard lengths {:?}",
				self.base_sequence_number,
				self.block_payloads.iter().map(Vec::len).collect::<Vec<_>>()
			);
			return;
		}

		let [d0, d1, d2, d3] = &mut self.block_payloads;
		let mut p0 = vec![0u8; block_len];
		let mut p1 = vec![0u8; block_len];
		let mut shards: [&mut [u8]; NR_DATA_SHARDS + NR_PARITY_SHARDS] = [
			d0.as_mut_slice(),
			d1.as_mut_slice(),
			d2.as_mut_slice(),
			d3.as_mut_slice(),
			p0.as_mut_slice(),
			p1.as_mut_slice(),
		];

		if let Err(e) = self.fec_encoder.encode(&mut shards) {
			tracing::warn!("Failed to encode audio FEC parity shards: {e}");
			return;
		}

		for (shard_index, parity) in [p0, p1].into_iter().enumerate() {
			let mut packet = Vec::with_capacity(RTP_HEADER_SIZE + AUDIO_FEC_HEADER_SIZE + block_len);
			write_rtp_header(
				&mut packet,
				RTP_PAYLOAD_TYPE_FEC,
				self.sequence_number.wrapping_add(shard_index as u16),
				0,
			);
			write_audio_fec_header(
				&mut packet,
				shard_index as u8,
				RTP_PAYLOAD_TYPE_AUDIO,
				self.base_sequence_number,
				self.base_timestamp,
			);
			packet.extend_from_slice(&parity);
			out.push(packet);
		}
	}
}

fn write_rtp_header(buf: &mut Vec<u8>, packet_type: u8, sequence_number: u16, timestamp: u32) {
	buf.push(0x80);
	buf.push(packet_type);
	buf.extend_from_slice(&sequence_number.to_be_bytes());
	buf.extend_from_slice(&timestamp.to_be_bytes());
	buf.extend_from_slice(&0u32.to_be_bytes());
}

fn write_audio_fec_header(
	buf: &mut Vec<u8>,
	shard_index: u8,
	payload_type: u8,
	base_sequence_number: u16,
	base_timestamp: u32,
) {
	buf.push(shard_index);
	buf.push(payload_type);
	buf.extend_from_slice(&base_sequence_number.to_be_bytes());
	buf.extend_from_slice(&base_timestamp.to_be_bytes());
	buf.extend_from_slice(&0u32.to_be_bytes());
}

pub(crate) struct AudioEncoder;

impl AudioEncoder {
	#[allow(clippy::too_many_arguments)]
	pub(crate) fn spawn(
		packet_duration_ms: u32,
		stream_config: &OpusStreamConfig,
		audio_rx: SharedAudioReceiver,
		audio_wanted: AudioWanted,
		keys_rx: SessionKeysReceiver,
		encrypt: bool,
		packet_tx: mpsc::Sender<Vec<u8>>,
		stop: ShutdownManager<SessionShutdownReason>,
		start_rx: watch::Receiver<bool>,
	) -> Result<(), ()> {
		tracing::debug!(
			"Creating audio encoder with sample rate {}, {} ms packets, {} channels ({} streams, {} coupled).",
			CAPTURE_SAMPLE_RATE,
			packet_duration_ms,
			stream_config.channels,
			stream_config.streams,
			stream_config.coupled_streams,
		);

		let packetizer =
			AudioPacketizer::new(CAPTURE_SAMPLE_RATE, packet_duration_ms, stream_config, keys_rx, encrypt)?;

		// Acquire the delay token synchronously before spawning so
		// `wait_shutdown_complete` waits for this thread to release `audio_rx`.
		let delay_stop = stop.delay_shutdown_token().map_err(|_| ())?;

		std::thread::Builder::new()
			.name("composer-moonlight-audio".to_string())
			.spawn(move || {
				run(
					packetizer,
					audio_rx,
					audio_wanted,
					packet_tx,
					stop,
					delay_stop,
					start_rx,
				);
			})
			.map_err(|e| tracing::error!("Failed to start audio encode thread: {e}"))?;

		Ok(())
	}
}

fn run(
	mut packetizer: AudioPacketizer,
	audio_rx: SharedAudioReceiver,
	audio_wanted: AudioWanted,
	packet_tx: mpsc::Sender<Vec<u8>>,
	stop: ShutdownManager<SessionShutdownReason>,
	delay_stop: async_shutdown::DelayShutdownToken<SessionShutdownReason>,
	mut start_rx: watch::Receiver<bool>,
) {
	let _session_stop_token = stop.trigger_shutdown_token(SessionShutdownReason::AudioEncoderStopped);

	{
		let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
			Ok(runtime) => runtime,
			Err(e) => {
				tracing::error!("Failed to build audio encoder wait runtime: {e}");
				drop(delay_stop);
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
			tracing::debug!("Audio encoder stopped before start signal.");
			drop(delay_stop);
			return;
		}
	}

	let audio_rx = audio_rx.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
	while audio_rx.try_recv().is_ok() {}
	let _wanted_guard = AudioWantedGuard::activate(audio_wanted);

	let mut buffer = AudioBuffer::new();
	let mut pcm = Vec::with_capacity(packetizer.frames_per_packet() * packetizer.output_channels());
	let mut packets = Vec::with_capacity(NR_PARITY_SHARDS + 1);

	while !stop.is_shutdown_triggered() {
		match audio_rx.recv_timeout(RECV_POLL_TIMEOUT) {
			Ok(chunk) => buffer.push_pcm(&chunk),
			Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
			Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
				tracing::debug!("Audio PCM channel closed.");
				break;
			},
		}

		let mut closed = false;
		while buffer.drain_packet(packetizer.frames_per_packet(), packetizer.output_channels(), &mut pcm) {
			packets.clear();
			if packetizer.encode_frame(&pcm, &mut packets).is_err() {
				continue;
			}
			for packet in packets.drain(..) {
				match packet_tx.try_send(packet) {
					Ok(()) => {},
					Err(mpsc::error::TrySendError::Full(_)) => {
						tracing::trace!("Audio packet queue full; dropping packet.");
					},
					Err(mpsc::error::TrySendError::Closed(_)) => {
						closed = true;
						break;
					},
				}
			}
			if closed {
				break;
			}
		}
		if closed {
			break;
		}
	}

	buffer.clear();
	drop(_wanted_guard);
	drop(audio_rx);
	drop(delay_stop);
	tracing::debug!("Audio encoder stopped.");
}

#[cfg(test)]
mod tests {
	use aes::cipher::{Array, BlockModeDecrypt, KeyIvInit};
	use inout::block_padding::Pkcs7;

	use super::*;
	use crate::session::SessionKeyData;
	use crate::session::stream::audio::{OPUS_HIGH_STEREO, OPUS_HIGH_SURROUND71, OPUS_SURROUND51, OPUS_SURROUND71};

	fn decrypt_audio_cbc(ciphertext: &[u8], key: &[u8], rikeyid: i64, seq: u16) -> Vec<u8> {
		let iv_seq = (rikeyid as u32).wrapping_add(u32::from(seq));
		let mut iv_bytes = [0u8; 16];
		iv_bytes[0..4].copy_from_slice(&iv_seq.to_be_bytes());
		let key: &Array<u8, _> = key.try_into().expect("16-byte key");
		let iv: &Array<u8, _> = (&iv_bytes[..]).try_into().expect("16-byte iv");
		let mut buf = ciphertext.to_vec();
		let plain = cbc::Decryptor::<aes::Aes128>::new(key, iv)
			.decrypt_padded::<Pkcs7>(&mut buf)
			.expect("valid PKCS7 padding");
		plain.to_vec()
	}

	fn sine_frame(frames: usize, channels: usize, phase_start: usize) -> Vec<i16> {
		let mut pcm = Vec::with_capacity(frames * channels);
		for i in 0..frames {
			let t = (phase_start + i) as f32 * 440.0 * std::f32::consts::TAU / 48_000.0;
			let sample = (t.sin() * 12_000.0) as i16;
			pcm.push(sample);
			pcm.push(-sample);
			for _ in 2..channels {
				pcm.push(0);
			}
		}
		pcm
	}

	#[test]
	fn encrypted_audio_packets_decrypt_decode_and_recover_via_moonlight_fec() {
		let key = vec![0x42u8; 16];
		// Exercise wrapping addition near u32::MAX on the IV sequence counter.
		let rikeyid = i64::from(u32::MAX - 1);
		let (_tx, rx) = watch::channel(SessionKeyData {
			remote_input_key: key.clone(),
			remote_input_key_id: rikeyid,
		});

		let mut packetizer = AudioPacketizer::new(48_000, 5, &OPUS_HIGH_STEREO, rx, true).expect("packetizer");
		assert_eq!(packetizer.frames_per_packet(), 240);

		let mut emitted = Vec::new();
		for block_i in 0..NR_DATA_SHARDS {
			let pcm = sine_frame(240, 2, block_i * 240);
			packetizer.encode_frame(&pcm, &mut emitted).expect("encode");
		}
		// 4 data packets + 2 FEC parity packets.
		assert_eq!(emitted.len(), NR_DATA_SHARDS + NR_PARITY_SHARDS);

		let mut decoder = opus::MSDecoder::new(
			48_000,
			OPUS_HIGH_STEREO.streams,
			OPUS_HIGH_STEREO.coupled_streams,
			&OPUS_HIGH_STEREO.mapping[..2],
		)
		.expect("opus decoder");

		let mut data_payloads = Vec::new();
		for (i, pkt) in emitted[..NR_DATA_SHARDS].iter().enumerate() {
			assert_eq!(pkt[0], 0x80);
			assert_eq!(pkt[1], RTP_PAYLOAD_TYPE_AUDIO);
			let seq = u16::from_be_bytes([pkt[2], pkt[3]]);
			let ts = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
			assert_eq!(seq, i as u16);
			assert_eq!(ts, (i as u32) * 5);

			let payload = &pkt[RTP_HEADER_SIZE..];
			let opus_bytes = decrypt_audio_cbc(payload, &key, rikeyid, seq);
			let mut decoded = vec![0i16; 240 * 2];
			let decoded_frames = decoder
				.decode(&opus_bytes, &mut decoded, false)
				.expect("valid opus frame");
			assert_eq!(decoded_frames, 240);
			data_payloads.push(payload.to_vec());
		}

		let mut parity_payloads = Vec::new();
		for (shard_index, pkt) in emitted[NR_DATA_SHARDS..].iter().enumerate() {
			assert_eq!(pkt[0], 0x80);
			assert_eq!(pkt[1], RTP_PAYLOAD_TYPE_FEC);
			assert_eq!(
				u16::from_be_bytes([pkt[2], pkt[3]]),
				(NR_DATA_SHARDS + shard_index) as u16
			);
			assert_eq!(pkt[12], shard_index as u8);
			assert_eq!(pkt[13], RTP_PAYLOAD_TYPE_AUDIO);
			assert_eq!(u16::from_be_bytes([pkt[14], pkt[15]]), 0);
			assert_eq!(u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]), 0);
			parity_payloads.push(pkt[RTP_HEADER_SIZE + AUDIO_FEC_HEADER_SIZE..].to_vec());
		}

		// Drop 2 of the 4 data shards and recover them with Moonlight's parity matrix.
		let mut rs = ReedSolomon::new(NR_DATA_SHARDS, NR_PARITY_SHARDS).expect("rs");
		rs.set_parity_matrix(&MOONLIGHT_AUDIO_PARITY_MATRIX).expect("matrix");
		let mut shards: Vec<Option<Vec<u8>>> = vec![
			None,
			Some(data_payloads[1].clone()),
			None,
			Some(data_payloads[3].clone()),
			Some(parity_payloads[0].clone()),
			Some(parity_payloads[1].clone()),
		];
		rs.reconstruct(&mut shards).expect("FEC recovery");
		assert_eq!(shards[0].as_deref(), Some(data_payloads[0].as_slice()));
		assert_eq!(shards[2].as_deref(), Some(data_payloads[2].as_slice()));
	}

	#[test]
	fn surround_configs_encode_and_rotate_keys() {
		let key1 = vec![0x11u8; 16];
		let key2 = vec![0x22u8; 16];
		let (tx, rx) = watch::channel(SessionKeyData {
			remote_input_key: key1.clone(),
			remote_input_key_id: 100,
		});

		for config in [&OPUS_SURROUND51, &OPUS_SURROUND71] {
			let mut packetizer = AudioPacketizer::new(48_000, 5, config, rx.clone(), true).expect("packetizer");
			let mut out = Vec::new();
			let pcm = sine_frame(240, config.channels as usize, 0);
			packetizer.encode_frame(&pcm, &mut out).expect("encode with key1");
			let pkt0 = &out[0];
			let opus0 = decrypt_audio_cbc(&pkt0[RTP_HEADER_SIZE..], &key1, 100, 0);
			assert!(!opus0.is_empty());

			tx.send_replace(SessionKeyData {
				remote_input_key: key2.clone(),
				remote_input_key_id: 200,
			});
			out.clear();
			packetizer.encode_frame(&pcm, &mut out).expect("encode with key2");
			let pkt1 = &out[0];
			let opus1 = decrypt_audio_cbc(&pkt1[RTP_HEADER_SIZE..], &key2, 200, 1);
			assert!(!opus1.is_empty());

			// Restore key1 for next config iteration.
			tx.send_replace(SessionKeyData {
				remote_input_key: key1.clone(),
				remote_input_key_id: 100,
			});
		}
	}

	#[test]
	fn high_bitrate_long_packets_stay_within_moonlight_udp_limit() {
		let (_tx, rx) = watch::channel(SessionKeyData {
			remote_input_key: vec![0x33u8; 16],
			remote_input_key_id: 42,
		});
		for (config, duration_ms) in [(&OPUS_HIGH_SURROUND71, 10u32), (&OPUS_HIGH_STEREO, 60u32)] {
			let mut packetizer =
				AudioPacketizer::new(48_000, duration_ms, config, rx.clone(), true).expect("packetizer");
			let mut emitted = Vec::new();
			let frames = packetizer.frames_per_packet();
			let channels = packetizer.output_channels();
			for i in 0..NR_DATA_SHARDS {
				let pcm = sine_frame(frames, channels, i * frames);
				packetizer.encode_frame(&pcm, &mut emitted).expect("encode");
			}
			assert_eq!(emitted.len(), NR_DATA_SHARDS + NR_PARITY_SHARDS);
			for pkt in &emitted {
				assert!(
					pkt.len() <= MAX_UDP_AUDIO_PACKET_SIZE,
					"datagram len {} exceeds {MAX_UDP_AUDIO_PACKET_SIZE} for duration={duration_ms}ms",
					pkt.len()
				);
			}
		}
	}
}
