//! Upstream path: `moonshine-core/src/session/stream/audio/buffer.rs`.
//!
//! Adapted for Composer's fixed 48 kHz 16-bit stereo PCM PipeWire sink
//! (`src/remote_audio.rs`), without upstream's PulseAudio server or `dasp`
//! resampler.

use std::collections::VecDeque;

pub(crate) const CAPTURE_SAMPLE_RATE: u32 = 48_000;
pub(crate) const CAPTURE_CHANNELS: usize = 2;
pub(crate) const BYTES_PER_SAMPLE: usize = 2;
pub(crate) const BYTES_PER_CAPTURE_FRAME: usize = CAPTURE_CHANNELS * BYTES_PER_SAMPLE;

/// Cap buffered PCM at 200 ms so lag never builds up if the encoder falls behind.
const MAX_BUFFERED_BYTES: usize = (CAPTURE_SAMPLE_RATE as usize / 5) * BYTES_PER_CAPTURE_FRAME;

pub(crate) struct AudioBuffer {
	bytes: VecDeque<u8>,
}

impl AudioBuffer {
	pub(crate) fn new() -> Self {
		Self {
			bytes: VecDeque::with_capacity(MAX_BUFFERED_BYTES),
		}
	}

	pub(crate) fn clear(&mut self) {
		self.bytes.clear();
	}

	pub(crate) fn push_pcm(&mut self, pcm: &[u8]) {
		if pcm.is_empty() {
			return;
		}
		let total = self.bytes.len() + pcm.len();
		if total <= MAX_BUFFERED_BYTES {
			self.bytes.extend(pcm);
			return;
		}
		// Drop an exact multiple of whole stereo frames from the front of the
		// combined [self.bytes | pcm] stream so frame alignment is preserved.
		let overflow = total - MAX_BUFFERED_BYTES;
		let drop_total = overflow.div_ceil(BYTES_PER_CAPTURE_FRAME) * BYTES_PER_CAPTURE_FRAME;
		if drop_total <= self.bytes.len() {
			self.bytes.drain(..drop_total);
			self.bytes.extend(pcm);
		} else {
			let skip_pcm = drop_total - self.bytes.len();
			self.bytes.clear();
			if skip_pcm < pcm.len() {
				self.bytes.extend(&pcm[skip_pcm..]);
			}
		}
	}

	pub(crate) fn len_frames(&self) -> usize {
		self.bytes.len() / BYTES_PER_CAPTURE_FRAME
	}

	/// Drain one packet of `frames_per_packet` frames as interleaved `i16` samples
	/// with `output_channels` channels (2, 6, or 8). Channels 0 and 1 hold FL/FR
	/// and any extra surround channels are zero-filled.
	pub(crate) fn drain_packet(
		&mut self,
		frames_per_packet: usize,
		output_channels: usize,
		out: &mut Vec<i16>,
	) -> bool {
		let needed_bytes = frames_per_packet.saturating_mul(BYTES_PER_CAPTURE_FRAME);
		if needed_bytes == 0 || output_channels < CAPTURE_CHANNELS || self.bytes.len() < needed_bytes {
			return false;
		}

		out.clear();
		out.reserve(frames_per_packet * output_channels);
		let extra_channels = output_channels - CAPTURE_CHANNELS;

		for _ in 0..frames_per_packet {
			let l0 = self.bytes.pop_front().unwrap();
			let l1 = self.bytes.pop_front().unwrap();
			let r0 = self.bytes.pop_front().unwrap();
			let r1 = self.bytes.pop_front().unwrap();
			out.push(i16::from_le_bytes([l0, l1]));
			out.push(i16::from_le_bytes([r0, r1]));
			for _ in 0..extra_channels {
				out.push(0);
			}
		}

		true
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn stereo_pcm(frames: &[(i16, i16)]) -> Vec<u8> {
		let mut bytes = Vec::with_capacity(frames.len() * BYTES_PER_CAPTURE_FRAME);
		for &(l, r) in frames {
			bytes.extend_from_slice(&l.to_le_bytes());
			bytes.extend_from_slice(&r.to_le_bytes());
		}
		bytes
	}

	#[test]
	fn drains_across_unaligned_chunk_boundaries() {
		let mut buf = AudioBuffer::new();
		let pcm = stereo_pcm(&[(10, -10), (20, -20), (30, -30), (40, -40)]);
		buf.push_pcm(&pcm[..3]);
		let mut out = Vec::new();
		assert!(!buf.drain_packet(2, 2, &mut out));

		buf.push_pcm(&pcm[3..9]);
		assert!(buf.drain_packet(2, 2, &mut out));
		assert_eq!(out, vec![10, -10, 20, -20]);
		assert!(!buf.drain_packet(2, 2, &mut out));

		buf.push_pcm(&pcm[9..]);
		assert!(buf.drain_packet(2, 2, &mut out));
		assert_eq!(out, vec![30, -30, 40, -40]);
		assert_eq!(buf.len_frames(), 0);
	}

	#[test]
	fn upmixes_stereo_to_surround_channels() {
		let mut buf = AudioBuffer::new();
		buf.push_pcm(&stereo_pcm(&[(100, -200), (300, -400)]));

		let mut out = Vec::new();
		assert!(buf.drain_packet(2, 6, &mut out));
		assert_eq!(out, vec![100, -200, 0, 0, 0, 0, 300, -400, 0, 0, 0, 0]);
	}

	#[test]
	fn overflow_drops_oldest_whole_frames_preserving_alignment() {
		let mut buf = AudioBuffer::new();
		let total_frames = (MAX_BUFFERED_BYTES / BYTES_PER_CAPTURE_FRAME) + 10;
		let frames: Vec<(i16, i16)> = (0..total_frames as i16).map(|i| (i, -i)).collect();
		let pcm = stereo_pcm(&frames);
		buf.push_pcm(&pcm[..MAX_BUFFERED_BYTES]);
		buf.push_pcm(&pcm[MAX_BUFFERED_BYTES..]);

		assert_eq!(buf.len_frames(), MAX_BUFFERED_BYTES / BYTES_PER_CAPTURE_FRAME);
		let mut out = Vec::new();
		assert!(buf.drain_packet(2, 2, &mut out));
		assert_eq!(out, vec![10, -10, 11, -11]);
	}

	#[test]
	fn overflow_with_unaligned_partial_frame_preserves_alignment() {
		let mut buf = AudioBuffer::new();
		let total_frames = (MAX_BUFFERED_BYTES / BYTES_PER_CAPTURE_FRAME) + 2;
		let frames: Vec<(i16, i16)> = (0..total_frames as i16).map(|i| (i, -i)).collect();
		let pcm = stereo_pcm(&frames);

		// Push 2 partial bytes, then an oversized unaligned remainder.
		buf.push_pcm(&pcm[..2]);
		buf.push_pcm(&pcm[2..pcm.len() - 1]);

		let mut out = Vec::new();
		assert!(buf.drain_packet(2, 2, &mut out));
		// First 2 whole frames (0 and 1) dropped; frame 2 starts aligned.
		assert_eq!(out, vec![2, -2, 3, -3]);
	}
}
