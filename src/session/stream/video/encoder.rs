//! Upstream path: none; written by us.
//!
//! The encoder the video pipeline drives, and the factory the host supplies
//! it through. Upstream encodes in this crate with Vulkan Video; here the host
//! opens an encoder for the codec the client negotiated, and decides how large
//! a stream that encoder takes. The pipeline only steers it: key frames,
//! reference invalidation, the bitrate ceiling and the quantiser of a key
//! frame or a still picture.

use std::time::Duration;

use super::VideoFormat;
use crate::session::compositor::frame::{DmabufFrame, ExportedFrame};

/// One encoded frame, ready for the packetiser.
pub struct EncodedFrame {
	pub data: Vec<u8>,
	pub is_key_frame: bool,
}

/// What the client negotiated, before the host fits it to its encoders.
#[derive(Clone, Copy, Debug)]
pub struct EncoderRequest {
	pub format: VideoFormat,
	pub width: u32,
	pub height: u32,
	pub fps: u32,
	pub bitrate_bps: u32,
	/// The reference-frame budget the client negotiated.
	pub max_reference_frames: u32,
}

/// An encoder for one session's stream.
pub trait VideoEncoder: Send {
	fn request_keyframe(&mut self);

	/// Whether `encode_dmabuf` is implemented. The pipeline then asks the
	/// host for dma-bufs instead of CPU pixels.
	fn accepts_dmabuf(&self) -> bool {
		false
	}

	/// Encode a frame that stays on the GPU.
	fn encode_dmabuf(&mut self, _frame: &DmabufFrame) -> Result<EncodedFrame, String> {
		Err("this encoder takes CPU frames only".into())
	}

	/// Encode the BGRA8 pixels of `frame`. The duration returned is the time
	/// spent converting them to the encoder's input, which the stream
	/// statistics report apart from the encode.
	fn encode_bgra(&mut self, frame: &ExportedFrame) -> Result<(EncodedFrame, Duration), String>;

	/// The client could not decode frames from `first_lost_frame` on.
	fn invalidate_reference_frames(&mut self, _first_lost_frame: u64) {}

	/// Code the next frames at this quantiser, or at the rate control's own
	/// again for `None`. Returns false when the encoder cannot.
	fn set_refresh_quality(&mut self, _quality: Option<u32>) -> bool {
		false
	}

	/// Code the next frames soft, or not. Returns false when the encoder
	/// cannot.
	fn set_soft(&mut self, _soft: bool) -> bool {
		false
	}

	/// The quantiser of the last frame, where the encoder reports it.
	fn quality(&self) -> Option<u32> {
		None
	}

	/// The rate the encoder must stay under from the next frame on.
	fn set_bitrate_ceiling(&mut self, _bitrate_bps: u32) {}
}

/// The host's encoders: how large a stream each codec takes, and opening one.
pub trait EncoderFactory: Send + Sync {
	/// The size a stream of `format` gets when the client asks for `width` x
	/// `height`.
	fn fit_size(&self, format: VideoFormat, width: u32, height: u32) -> (u32, u32);

	/// The bitrate a stream of `format` gets when the client asks for
	/// `bitrate_bps` at `width` x `height`.
	fn fit_bitrate(&self, format: VideoFormat, bitrate_bps: u32, width: u32, height: u32) -> u32;

	/// Open an encoder for the stream the client negotiated, fitted as
	/// `fit_size` and `fit_bitrate` fit it.
	fn open(&self, request: EncoderRequest) -> Result<Box<dyn VideoEncoder>, String>;
}
