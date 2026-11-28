//! Upstream path: `moonshine-core/src/session/compositor/input.rs`.
//!
//! Reduced to the event enum. Upstream's 850 lines applied these to its own
//! Smithay state; Composer applies them through its shell input dispatcher, so
//! only the vocabulary crosses the boundary. Touch, pen and gamepad variants
//! are gone with the rest of that milestone.
//!
//! Session start and end travel on the same channel as input so the host
//! sees them in order: a client that takes over a running session sends the
//! old session's end before its own start.

use super::CompositorLaunch;

/// One event from the client or the session, on its way to the compositor.
#[derive(Clone, Debug)]
pub enum CompositorInputEvent {
	/// A session started (or a client took over): adopt this size.
	SessionStarted(CompositorLaunch),
	/// The session ended; release whatever the client still held.
	SessionEnded,
	/// A key was pressed. `keycode` is a Linux evdev keycode.
	KeyDown { keycode: u32 },
	/// A key was released. `keycode` is a Linux evdev keycode.
	KeyUp { keycode: u32 },
	/// Text typed on the client (a soft keyboard or IME), to be injected
	/// through the seat's keyboard layout.
	Text(String),
	/// Absolute pointer motion, in pixels relative to the client's screen.
	MouseMoveAbsolute {
		x: i16,
		y: i16,
		screen_width: i16,
		screen_height: i16,
	},
	/// Relative pointer motion in pixels.
	MouseMoveRelative { dx: i16, dy: i16 },
	/// A mouse button was pressed. `button` is a Linux button code, so
	/// `BTN_LEFT` is `0x110`.
	MouseButtonDown { button: u32 },
	/// A mouse button was released.
	MouseButtonUp { button: u32 },
	/// Vertical scroll. Positive scrolls up.
	ScrollVertical { amount: i16 },
	/// Horizontal scroll.
	ScrollHorizontal { amount: i16 },
}
