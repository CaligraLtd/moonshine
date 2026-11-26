use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StateData {
	unique_id: String,
	#[serde(default)]
	clients: HashSet<String>,
	#[serde(default)]
	paired_certs: HashSet<String>,
	#[serde(default)]
	client_certs: BTreeMap<String, String>,
}

impl StateData {
	fn new() -> Self {
		Self {
			unique_id: uuid::Uuid::new_v4().to_string(),
			clients: Default::default(),
			paired_certs: Default::default(),
			client_certs: Default::default(),
		}
	}
}

#[derive(Clone)]
pub struct PersistentState {
	data: Arc<RwLock<StateData>>,
	path: PathBuf,
}

impl PersistentState {
	pub(crate) fn new() -> Result<Self, ()> {
		Self::new_in(state_directory()?)
	}

	pub(crate) fn new_in(dir: PathBuf) -> Result<Self, ()> {
		let path = dir.join("state.json");

		let data = if path.exists() {
			let serialized =
				std::fs::read_to_string(&path).map_err(|e| tracing::error!("Failed to read state file: {e}"))?;
			let data: StateData = serde_json::from_str(&serialized)
				.map_err(|e| tracing::error!("Failed to parse state file at '{}': {e}", path.display()))?;

			tracing::debug!("Successfully loaded state from {:?}", path);
			tracing::trace!("State: {data:?}");

			data
		} else {
			StateData::new()
		};

		let state = Self {
			data: Arc::new(RwLock::new(data)),
			path,
		};
		state.save()?;

		Ok(state)
	}

	pub fn get_uuid(&self) -> Result<String, ()> {
		let data = self
			.data
			.read()
			.map_err(|poison| tracing::error!("RwLock poisoned: {poison}"))?;
		Ok(data.unique_id.clone())
	}

	pub(crate) fn save(&self) -> Result<(), ()> {
		let data = self
			.data
			.write()
			.map_err(|poison| tracing::error!("RwLock poisoned: {poison}"))?;
		self.write_locked(&data)
	}

	fn write_locked(&self, data: &StateData) -> Result<(), ()> {
		let serialized =
			serde_json::to_string_pretty(data).map_err(|e| tracing::warn!("Failed to serialize state: {e}"))?;
		let parent_dir = self
			.path
			.parent()
			.ok_or_else(|| tracing::warn!("Failed to get state dir for file {:?}", self.path))?;
		std::fs::create_dir_all(parent_dir).map_err(|e| tracing::warn!("Failed to create state dir: {e}"))?;

		let tmp_path = parent_dir.join(format!(
			".state.json.tmp.{}.{}",
			std::process::id(),
			uuid::Uuid::new_v4()
		));
		let write_result = (|| -> std::io::Result<()> {
			let mut file = std::fs::OpenOptions::new()
				.write(true)
				.create_new(true)
				.mode(0o600)
				.open(&tmp_path)?;
			file.write_all(serialized.as_bytes())?;
			file.sync_all()?;
			drop(file);
			std::fs::rename(&tmp_path, &self.path)?;
			Ok(())
		})();
		if let Err(e) = write_result {
			let _ = std::fs::remove_file(&tmp_path);
			tracing::warn!("Failed to save state file: {e}");
			return Err(());
		}
		Ok(())
	}

	pub(crate) fn has_client(&self, client: String) -> Result<bool, ()> {
		let data = self
			.data
			.read()
			.map_err(|poison| tracing::error!("RwLock poisoned: {poison}"))?;
		Ok(data.clients.contains(&client))
	}

	pub(crate) fn add_paired_client(&self, client: String, fingerprint: Option<String>) -> Result<(), ()> {
		let mut data = self
			.data
			.write()
			.map_err(|poison| tracing::error!("RwLock poisoned: {poison}"))?;
		let mut next = data.clone();
		let mut changed = next.clients.insert(client.clone());
		if let Some(fp) = fingerprint {
			if let Some(previous) = next.client_certs.insert(client, fp.clone())
				&& previous != fp
			{
				changed = true;
				if !next.client_certs.values().any(|other| other == &previous) {
					next.paired_certs.remove(&previous);
				}
			}
			changed |= next.paired_certs.insert(fp);
		}
		if changed {
			self.write_locked(&next)?;
			*data = next;
		}
		Ok(())
	}

	pub(crate) fn has_paired_cert(&self, fingerprint: String) -> Result<bool, ()> {
		let data = self
			.data
			.read()
			.map_err(|poison| tracing::error!("RwLock poisoned: {poison}"))?;
		Ok(data.paired_certs.contains(&fingerprint))
	}

	pub(crate) fn client_ids(&self) -> Result<Vec<String>, ()> {
		let data = self
			.data
			.read()
			.map_err(|poison| tracing::error!("RwLock poisoned: {poison}"))?;
		let mut ids: Vec<String> = data.clients.iter().cloned().collect();
		ids.sort();
		Ok(ids)
	}

	pub(crate) fn remove_client(&self, client: &str) -> Result<bool, ()> {
		let mut data = self
			.data
			.write()
			.map_err(|poison| tracing::error!("RwLock poisoned: {poison}"))?;
		let mut next = data.clone();
		let removed = next.clients.remove(client);
		if let Some(fp) = next.client_certs.remove(client)
			&& !next.client_certs.values().any(|other| other == &fp)
		{
			next.paired_certs.remove(&fp);
		}
		if next.clients.is_empty() {
			next.paired_certs.clear();
			next.client_certs.clear();
		}
		if removed {
			self.write_locked(&next)?;
			*data = next;
		}
		Ok(removed)
	}

	pub(crate) fn remove_all_paired_certs(&self) -> Result<(), ()> {
		let mut data = self
			.data
			.write()
			.map_err(|poison| tracing::error!("RwLock poisoned: {poison}"))?;
		let mut next = data.clone();
		next.paired_certs.clear();
		next.client_certs.clear();
		self.write_locked(&next)?;
		*data = next;
		Ok(())
	}
}

/// `$XDG_CONFIG_HOME/composer/moonlight/`, matching where the RDP backend keeps
/// its identity. Upstream used `dirs::data_dir()/moonshine/`.
pub(crate) fn state_directory() -> Result<PathBuf, ()> {
	let base = match std::env::var_os("XDG_CONFIG_HOME") {
		Some(value) if PathBuf::from(&value).is_absolute() => PathBuf::from(value),
		_ => {
			let home =
				std::env::var_os("HOME").ok_or_else(|| tracing::error!("Neither XDG_CONFIG_HOME nor HOME is set."))?;
			let home = PathBuf::from(home);
			if !home.is_absolute() {
				tracing::error!("HOME is not an absolute path.");
				return Err(());
			}
			home.join(".config")
		},
	};
	Ok(base.join("composer").join("moonlight"))
}
