//! Frame export types for the compositor-to-encoder pipeline.
//!
//! `ExportedFrame` is the single frame-exchange type between the compositor
//! and the video pipeline. It replaces the PipeWire-based `CapturedFrame`.

use std::sync::Arc;
use std::time::Instant;

/// Color space of the compositor output frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum FrameColorSpace {
	/// sRGB (BT.709 primaries, sRGB EOTF, BT.709 matrix).
	#[default]
	Srgb,
	/// HDR10 (BT.2020 primaries, PQ EOTF, BT.2020 NCL matrix).
	///
	/// The pixel data is already BT.2020+PQ encoded; the encoder converts it
	/// straight to YUV (passthrough).
	Bt2020Pq,
	/// scRGB (BT.709 primaries, linear light, typically FP16 with values > 1.0
	/// for HDR highlights).
	///
	/// Used by DXGI HDR games whose swapchain negotiates
	/// `VK_COLOR_SPACE_EXTENDED_SRGB_LINEAR_EXT`. The encoder must apply a
	/// BT.709→BT.2020 gamut mapping and PQ OETF before YUV conversion (it is
	/// *not* a passthrough), so it is tracked separately from `Bt2020Pq`.
	ScrgbLinear,
}

/// Static HDR metadata (HDR10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HdrMetadata {
	/// Mastering display color primaries (CIE 1931 xy, in 0.00002 units).
	pub display_primaries: [(u16, u16); 3],
	/// White point (CIE 1931 xy, in 0.00002 units).
	pub white_point: (u16, u16),
	/// Maximum luminance in 0.0001 cd/m² units.
	pub max_luminance: u32,
	/// Minimum luminance in 0.0001 cd/m² units.
	pub min_luminance: u32,
	/// Maximum content light level in cd/m² (nits).
	pub max_cll: u16,
	/// Maximum frame-average light level in cd/m² (nits).
	pub max_fall: u16,
}

/// HDR mode state sent from the video pipeline to the control stream.
///
/// Combines the `enabled` flag (whether the client should be in HDR mode)
/// with optional HDR metadata. The `enabled` flag toggles based on actual
/// frame content — SDR frames set it to false, HDR frames set it to true.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HdrModeState {
	/// Whether the client's display should be in HDR mode.
	pub enabled: bool,
	/// HDR10 static metadata from the composited content.
	pub metadata: Option<HdrMetadata>,
}

impl HdrModeState {
	/// Create an initial HDR mode state with the given enabled flag.
	/// Metadata is `None` until the video pipeline provides it.
	pub fn new(enabled: bool) -> Self {
		Self {
			enabled,
			metadata: None,
		}
	}
}

impl HdrMetadata {
	/// Reasonable fallback metadata for HDR10 when applications don't provide
	/// their own. Uses BT.2020 primaries, D65 white point, and a conservative
	/// 1000 nit peak luminance.
	pub fn fallback() -> Self {
		Self {
			// BT.2020 display primaries in 0.00002 units.
			display_primaries: [
				(34000, 16000), // Red:   0.680, 0.320
				(13250, 34500), // Green: 0.265, 0.690
				(7500, 3000),   // Blue:  0.150, 0.060
			],
			// D65 white point in 0.00002 units.
			white_point: (15635, 16450), // 0.3127, 0.3290
			// 1000 nits max luminance in 0.0001 cd/m².
			max_luminance: 10_000_000,
			// 0.001 nits min luminance in 0.0001 cd/m².
			min_luminance: 10,
			// Unknown content light levels.
			max_cll: 0,
			max_fall: 0,
		}
	}
}

/// A compositor frame handed to the encoder.
///
/// Upstream passed DMA-BUF planes for Vulkan Video to import. Here the
/// compositor sends its CPU readback, or, once the encoder has asked for it
/// through the bridge's `dmabuf_wanted` flag, the frame left on the GPU.
#[derive(Clone, Debug)]
pub struct ExportedFrame {
	/// BGRA8 pixels, `stride` bytes per row. Empty when `dmabuf` is set.
	pub bytes: Arc<Vec<u8>>,
	/// The frame as a dma-buf the encoder imports itself.
	pub dmabuf: Option<DmabufFrame>,
	/// Bytes per row, which may exceed `width * 4`.
	pub stride: u32,
	/// Frame width in pixels.
	pub width: u32,
	/// Frame height in pixels.
	pub height: u32,
	/// When the compositor produced it, for the channel-wait statistic.
	pub created_at: Instant,
	/// The picture of the frame before, sent again because nothing has
	/// changed: what the encoder may spend on making it finer.
	pub repeat: bool,
}

/// A frame that stays on the GPU: a single-plane dma-buf the compositor
/// rendered into. `buffer_id` names the underlying buffer so an encoder can
/// import it once and reuse the import; `fd` is valid while the frame lives.
/// `lease` keeps the buffer reserved until the encoder drops the frame.
#[derive(Clone)]
pub struct DmabufFrame {
	pub buffer_id: u64,
	pub fd: std::os::fd::RawFd,
	pub width: u32,
	pub height: u32,
	pub stride: u32,
	pub offset: u32,
	pub size: u32,
	pub modifier: u64,
	/// DRM fourcc of the pixels.
	pub drm_fourcc: u32,
	pub lease: Arc<dyn Send + Sync>,
}

impl std::fmt::Debug for DmabufFrame {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("DmabufFrame")
			.field("buffer_id", &self.buffer_id)
			.field("fd", &self.fd)
			.field("width", &self.width)
			.field("height", &self.height)
			.field("stride", &self.stride)
			.field("offset", &self.offset)
			.field("size", &self.size)
			.field("modifier", &format_args!("{:#x}", self.modifier))
			.field("drm_fourcc", &format_args!("{:#x}", self.drm_fourcc))
			.finish_non_exhaustive()
	}
}
