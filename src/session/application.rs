//! Upstream path: `moonshine-core/src/session/application.rs`.
//!
//! Reduced to the description a client needs. Upstream launches an
//! application under systemd; Composer is the application, so the command,
//! pre/post commands and systemd plumbing are gone.

use serde::{Deserialize, Serialize};

/// An entry in the client's app list.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ApplicationConfig {
	/// Title of the application, shown on the client's tile.
	pub title: String,
}

impl ApplicationConfig {
	/// Clients only accept non-negative application ids, so the title's hash is
	/// masked. Same derivation as upstream, so an id stays stable across
	/// restarts without storing it.
	pub fn id(&self) -> i32 {
		use std::hash::{DefaultHasher, Hash, Hasher};

		let mut hasher = DefaultHasher::new();
		self.title.hash(&mut hasher);
		(hasher.finish() as i32) & i32::MAX
	}
}
