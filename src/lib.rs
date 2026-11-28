//! Moonlight/GameStream host protocol.
//!
//! Vendored from hgaiser/moonshine at ccfbee04, BSD 2-Clause; see `LICENSE` and
//! `README.md` for what was removed and what was modified.

#![allow(clippy::result_unit_err)]
// Upstream carries paths this milestone does not use: audio's CBC cipher, the
// rumble and LED feedback commands, HDR colour spaces. They are kept so the
// diff against upstream stays small, and so audio and gamepads are a matter of
// wiring rather than re-vendoring.
#![allow(dead_code)]

pub mod clients;
pub(crate) mod crypto;
pub mod discovery;
pub mod rtsp;
pub mod session;
pub(crate) mod state;
pub mod tls;
pub mod webserver;

/// Reasons for initiating a global shutdown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownReason {
	/// Application quit signal (Ctrl+C or SIGTERM).
	AppQuit = 1,
	/// HTTP webserver is shutting down.
	HttpShutdown = 2,
	/// HTTPS webserver is shutting down.
	HttpsShutdown = 3,
	/// RTSP server is shutting down.
	RtspShutdown = 4,
	/// Session manager guard token.
	SessionManagerShutdown = 5,
}
