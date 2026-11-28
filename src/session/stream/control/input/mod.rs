use async_shutdown::ShutdownManager;
use strum_macros::FromRepr;

use crate::session::compositor::input::CompositorInputEvent;
use crate::session::manager::SessionShutdownReason;

use self::{
	keyboard::Key,
	mouse::{MouseButton, MouseMoveAbsolute, MouseMoveRelative, MouseScrollHorizontal, MouseScrollVertical},
};

mod keyboard;
mod mouse;

#[derive(FromRepr)]
#[repr(u32)]
enum InputEventType {
	KeyDown = 0x00000003,
	KeyUp = 0x00000004,
	MouseMoveAbsolute = 0x00000005,
	MouseMoveRelative = 0x00000007,
	MouseButtonDown = 0x00000008,
	MouseButtonUp = 0x00000009,
	MouseScrollVertical = 0x0000000A,
	/// UTF-8 text from a soft keyboard or IME (`NV_UNICODE_PACKET`): the
	/// text follows the type, NUL-padded to the client's fixed buffer.
	Utf8Text = 0x00000017,
	MouseScrollHorizontal = 0x55000001,
}

#[derive(Debug)]
#[repr(u32)]
enum InputEvent {
	KeyDown(Key),
	KeyUp(Key),
	MouseMoveAbsolute(MouseMoveAbsolute),
	MouseMoveRelative(MouseMoveRelative),
	MouseButtonDown(MouseButton),
	MouseButtonUp(MouseButton),
	MouseScrollVertical(MouseScrollVertical),
	MouseScrollHorizontal(MouseScrollHorizontal),
	Utf8Text(String),
}

/// The text of a `Utf8Text` packet body: up to the first NUL, lossily decoded.
fn utf8_text(body: &[u8]) -> String {
	let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
	String::from_utf8_lossy(&body[..end]).into_owned()
}

impl InputEvent {
	fn from_bytes(buffer: &[u8]) -> Result<Self, ()> {
		if buffer.len() < 4 {
			tracing::warn!(
				"Expected control message to have at least 4 bytes, got {}",
				buffer.len()
			);
			return Err(());
		}

		let event_type = u32::from_le_bytes(buffer[..4].try_into().unwrap());
		match InputEventType::from_repr(event_type) {
			Some(InputEventType::KeyDown) => Ok(InputEvent::KeyDown(Key::from_bytes(&buffer[4..])?)),
			Some(InputEventType::KeyUp) => Ok(InputEvent::KeyUp(Key::from_bytes(&buffer[4..])?)),
			Some(InputEventType::MouseMoveAbsolute) => Ok(InputEvent::MouseMoveAbsolute(
				MouseMoveAbsolute::from_bytes(&buffer[4..])?,
			)),
			Some(InputEventType::MouseMoveRelative) => Ok(InputEvent::MouseMoveRelative(
				MouseMoveRelative::from_bytes(&buffer[4..])?,
			)),
			Some(InputEventType::MouseButtonDown) => {
				Ok(InputEvent::MouseButtonDown(MouseButton::from_bytes(&buffer[4..])?))
			},
			Some(InputEventType::MouseButtonUp) => {
				Ok(InputEvent::MouseButtonUp(MouseButton::from_bytes(&buffer[4..])?))
			},
			Some(InputEventType::MouseScrollVertical) => Ok(InputEvent::MouseScrollVertical(
				MouseScrollVertical::from_bytes(&buffer[4..])?,
			)),
			Some(InputEventType::MouseScrollHorizontal) => Ok(InputEvent::MouseScrollHorizontal(
				MouseScrollHorizontal::from_bytes(&buffer[4..])?,
			)),
			Some(InputEventType::Utf8Text) => Ok(InputEvent::Utf8Text(utf8_text(&buffer[4..]))),
			None => {
				// 0x0C and 0x0D are gamepad packets (multi-controller and
				// controller arrival), which this host does not implement.
				if matches!(event_type, 0x0C | 0x0D) {
					tracing::debug!("Ignoring gamepad event type: {event_type:#x}");
				} else {
					tracing::warn!("Received unknown event type: {event_type}");
				}
				Err(())
			},
		}
	}
}

pub(crate) struct InputHandler {
	input_tx: calloop::channel::Sender<CompositorInputEvent>,
}

impl InputHandler {
	pub fn new(
		input_tx: calloop::channel::Sender<CompositorInputEvent>,
		_stop_session_manager: ShutdownManager<SessionShutdownReason>,
	) -> Result<Self, ()> {
		Ok(Self { input_tx })
	}

	async fn handle_input(&self, event: InputEvent) -> Result<(), ()> {
		match event {
			InputEvent::KeyDown(key) => {
				if let Some(keycode) = key.to_linux_keycode() {
					tracing::trace!("Pressing key: {key:?} (keycode: {keycode})");
					let _ = self.input_tx.send(CompositorInputEvent::KeyDown { keycode });
				}
			},
			InputEvent::KeyUp(key) => {
				if let Some(keycode) = key.to_linux_keycode() {
					tracing::trace!("Releasing key: {key:?} (keycode: {keycode})");
					let _ = self.input_tx.send(CompositorInputEvent::KeyUp { keycode });
				}
			},
			InputEvent::MouseMoveAbsolute(event) => {
				tracing::trace!("Absolute mouse movement: {event:?}");
				let _ = self.input_tx.send(CompositorInputEvent::MouseMoveAbsolute {
					x: event.x,
					y: event.y,
					screen_width: event.screen_width,
					screen_height: event.screen_height,
				});
			},
			InputEvent::MouseMoveRelative(event) => {
				tracing::trace!("Moving mouse relative: {event:?}");
				let _ = self.input_tx.send(CompositorInputEvent::MouseMoveRelative {
					dx: event.x,
					dy: event.y,
				});
			},
			InputEvent::MouseButtonDown(button) => {
				tracing::trace!("Pressing mouse button: {button:?}");
				let button_code: u32 = button.into();
				let _ = self
					.input_tx
					.send(CompositorInputEvent::MouseButtonDown { button: button_code });
			},
			InputEvent::MouseButtonUp(button) => {
				tracing::trace!("Releasing mouse button: {button:?}");
				let button_code: u32 = button.into();
				let _ = self
					.input_tx
					.send(CompositorInputEvent::MouseButtonUp { button: button_code });
			},
			InputEvent::MouseScrollVertical(event) => {
				tracing::trace!("Scrolling vertically: {event:?}");
				let _ = self
					.input_tx
					.send(CompositorInputEvent::ScrollVertical { amount: event.amount });
			},
			InputEvent::MouseScrollHorizontal(event) => {
				tracing::trace!("Scrolling horizontally: {event:?}");
				let _ = self
					.input_tx
					.send(CompositorInputEvent::ScrollHorizontal { amount: event.amount });
			},
			InputEvent::Utf8Text(text) => {
				if !text.is_empty() {
					tracing::trace!("Typing text: {} chars", text.chars().count());
					let _ = self.input_tx.send(CompositorInputEvent::Text(text));
				}
			},
		}
		Ok(())
	}

	pub async fn handle_raw_input(&self, event: &[u8]) -> Result<(), ()> {
		let event = InputEvent::from_bytes(event)?;
		self.handle_input(event).await
	}
}

#[cfg(test)]
mod tests {
	use super::{InputEvent, InputEventType};

	#[test]
	fn parses_a_key_event() {
		// KeyDown, then the NV_KEYBOARD_PACKET body: flags, little-endian
		// key code, modifiers, two reserved bytes.
		let payload = [0x03, 0x00, 0x00, 0x00, 0x00, 0x41, 0x00, 0x00, 0x00, 0x00];
		assert!(matches!(InputEvent::from_bytes(&payload), Ok(InputEvent::KeyDown(_))));
	}

	#[test]
	fn rejects_a_truncated_event() {
		assert!(InputEvent::from_bytes(&[0x03, 0x00]).is_err());
	}

	#[test]
	fn parses_a_utf8_text_event_up_to_the_nul() {
		// Utf8Text, then "héllo" NUL-padded as a client's fixed buffer is.
		let mut payload = vec![0x17, 0x00, 0x00, 0x00];
		payload.extend_from_slice("héllo".as_bytes());
		payload.extend_from_slice(&[0; 8]);
		match InputEvent::from_bytes(&payload) {
			Ok(InputEvent::Utf8Text(text)) => assert_eq!(text, "héllo"),
			other => panic!("expected text, got {other:?}"),
		}
		// An empty body is an empty string, not an error.
		assert!(matches!(
			InputEvent::from_bytes(&[0x17, 0x00, 0x00, 0x00]),
			Ok(InputEvent::Utf8Text(text)) if text.is_empty()
		));
	}

	#[test]
	fn dropped_event_types_are_no_longer_recognised() {
		// Touch, pen and gamepad packets belong to a later milestone. A client
		// that sends one gets it dropped rather than mis-parsed.
		for magic in [0x55000002u32, 0x55000003, 0x0000000C] {
			assert!(
				InputEventType::from_repr(magic).is_none(),
				"{magic:#x} should be unknown"
			);
		}
	}
}
