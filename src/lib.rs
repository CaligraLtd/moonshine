//! Moonlight/GameStream host protocol.
//!
//! From hgaiser/moonshine at ccfbee04, BSD 2-Clause; see `LICENSE`. The
//! commit log of this branch records what was removed and what was modified.

#![allow(clippy::result_unit_err)]
// Upstream carries paths this milestone does not use: audio's CBC cipher, the
// rumble and LED feedback commands, HDR colour spaces. They are kept so the
// diff against upstream stays small, and so audio and gamepads are a matter of
// wiring rather than a rebase.
#![allow(dead_code)]

pub mod clients;
pub(crate) mod crypto;
pub mod discovery;
pub mod rtsp;
pub mod session;
pub(crate) mod state;
pub mod tls;
pub mod webserver;

/// Collapse an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) back to plain IPv4.
pub(crate) fn unmap_v4_mapped(addr: std::net::SocketAddr) -> std::net::SocketAddr {
	match addr.ip() {
		std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
			Some(v4) => std::net::SocketAddr::new(std::net::IpAddr::V4(v4), addr.port()),
			None => addr,
		},
		std::net::IpAddr::V4(_) => addr,
	}
}

/// Whether `peer` shares an IP address with `expected` (when an expected peer
/// was recorded from an authenticated `/launch` or `/resume` request). Fails
/// closed when no expected peer has been recorded.
pub(crate) fn peer_ip_matches(peer: std::net::SocketAddr, expected: Option<std::net::SocketAddr>) -> bool {
	match expected {
		Some(expected) => unmap_v4_mapped(peer).ip() == unmap_v4_mapped(expected).ip(),
		None => false,
	}
}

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

#[cfg(test)]
mod tests {
	use super::*;
	use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

	#[test]
	fn peer_ip_matches_fails_closed_without_expected_peer() {
		let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 48010);
		let v4_mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::new(192, 168, 1, 10).to_ipv6_mapped()), 47984);
		let other = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 11)), 48010);
		let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 48010);

		assert!(!peer_ip_matches(v4, None));
		assert!(peer_ip_matches(v4, Some(v4_mapped)));
		assert!(!peer_ip_matches(other, Some(v4)));
		assert!(!peer_ip_matches(v6, Some(v4)));
	}
}
