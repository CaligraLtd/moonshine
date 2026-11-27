//! Upstream path: `moonshine-core/src/session/stream/audio/mod.rs`.
//!
//! Ported from upstream moonshine without its PulseAudio server: PCM arrives
//! from Composer's PipeWire sink (`src/remote_audio.rs`) over `SessionBridge`.

use std::net::SocketAddr;
use std::sync::Arc;

use async_shutdown::ShutdownManager;
use serde::{Deserialize, Serialize};
use strum_macros::Display;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

use crate::session::SessionKeysReceiver;
use crate::session::compositor::{AudioWanted, SharedAudioReceiver};
use crate::session::manager::SessionShutdownReason;

use self::encoder::AudioEncoder;

mod buffer;
mod encoder;

/// Configuration for the audio stream.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct AudioStreamConfig {
	/// Port to use for streaming audio data.
	pub port: u16,
}

impl Default for AudioStreamConfig {
	fn default() -> Self {
		Self { port: 48000 }
	}
}

/// Number of audio channels requested by the client.
#[derive(Clone, Copy, Debug, Default, Display, PartialEq, PartialOrd)]
pub enum AudioChannels {
	#[default]
	Stereo = 2,
	Surround51 = 6,
	Surround71 = 8,
}

impl From<u8> for AudioChannels {
	fn from(value: u8) -> Self {
		match value {
			6 => Self::Surround51,
			8 => Self::Surround71,
			_ => Self::Stereo,
		}
	}
}

/// Opus multistream configuration for a specific channel layout.
#[derive(Clone, Debug)]
pub struct OpusStreamConfig {
	pub channels: AudioChannels,
	pub streams: u8,
	pub coupled_streams: u8,
	pub mapping: [u8; 8],
	pub bitrate: u32,
}

/// Pre-defined Opus stream configurations matching Sunshine's behavior.
pub(crate) const OPUS_STEREO: OpusStreamConfig = OpusStreamConfig {
	channels: AudioChannels::Stereo,
	streams: 1,
	coupled_streams: 1,
	mapping: [0, 1, 0, 0, 0, 0, 0, 0],
	bitrate: 96_000,
};

pub(crate) const OPUS_HIGH_STEREO: OpusStreamConfig = OpusStreamConfig {
	channels: AudioChannels::Stereo,
	streams: 1,
	coupled_streams: 1,
	mapping: [0, 1, 0, 0, 0, 0, 0, 0],
	bitrate: 512_000,
};

pub(crate) const OPUS_SURROUND51: OpusStreamConfig = OpusStreamConfig {
	channels: AudioChannels::Surround51,
	streams: 4,
	coupled_streams: 2,
	mapping: [0, 1, 4, 5, 2, 3, 0, 0],
	bitrate: 256_000,
};

pub(crate) const OPUS_HIGH_SURROUND51: OpusStreamConfig = OpusStreamConfig {
	channels: AudioChannels::Surround51,
	streams: 6,
	coupled_streams: 0,
	mapping: [0, 1, 2, 3, 4, 5, 0, 0],
	bitrate: 1_536_000,
};

pub(crate) const OPUS_SURROUND71: OpusStreamConfig = OpusStreamConfig {
	channels: AudioChannels::Surround71,
	streams: 5,
	coupled_streams: 3,
	mapping: [0, 1, 4, 5, 6, 7, 2, 3],
	bitrate: 450_000,
};

pub(crate) const OPUS_HIGH_SURROUND71: OpusStreamConfig = OpusStreamConfig {
	channels: AudioChannels::Surround71,
	streams: 8,
	coupled_streams: 0,
	mapping: [0, 1, 2, 3, 4, 5, 6, 7],
	bitrate: 2_048_000,
};

/// All standard configurations, ordered for RTSP DESCRIBE emission.
pub(crate) const ALL_AUDIO_CONFIGS: [&OpusStreamConfig; 6] = [
	&OPUS_STEREO,
	&OPUS_HIGH_STEREO,
	&OPUS_SURROUND51,
	&OPUS_HIGH_SURROUND51,
	&OPUS_SURROUND71,
	&OPUS_HIGH_SURROUND71,
];

/// Audio configuration negotiated between client and server.
#[derive(Clone, Debug)]
pub struct AudioConfig {
	pub channels: AudioChannels,
	pub channel_mask: u32,
	pub high_quality: bool,
	pub stream_config: OpusStreamConfig,
}

impl Default for AudioConfig {
	fn default() -> Self {
		Self {
			channels: AudioChannels::default(),
			channel_mask: 0x3,
			high_quality: true,
			stream_config: OPUS_HIGH_STEREO,
		}
	}
}

impl AudioConfig {
	/// Select the appropriate OpusStreamConfig based on channel count and quality.
	pub fn from_channels(channels: AudioChannels, channel_mask: u32, high_quality: bool) -> Self {
		let stream_config = match (channels, high_quality) {
			(AudioChannels::Surround51, false) => OPUS_SURROUND51,
			(AudioChannels::Surround51, true) => OPUS_HIGH_SURROUND51,
			(AudioChannels::Surround71, false) => OPUS_SURROUND71,
			(AudioChannels::Surround71, true) => OPUS_HIGH_SURROUND71,
			(_, false) => OPUS_STEREO,
			(_, true) => OPUS_HIGH_STEREO,
		};
		Self {
			channels,
			channel_mask,
			high_quality,
			stream_config,
		}
	}
}

#[derive(Clone, Default)]
pub struct AudioStreamContext {
	/// Duration of each audio packet in milliseconds (typically 5 ms for Moonlight).
	pub packet_duration_ms: u32,
	/// Whether to enable QoS on the audio socket.
	pub qos: bool,
	/// Negotiated audio configuration for the stream.
	pub audio_config: AudioConfig,
	/// Whether the client has enabled audio encryption.
	pub encrypt_audio: bool,
}

/// Handle returned by `AudioStream::start` that gates the encoder and packet handler.
#[derive(Clone)]
pub(crate) struct AudioStreamHandle {
	start_tx: watch::Sender<bool>,
}

impl AudioStreamHandle {
	pub(crate) fn trigger(&self) {
		let _ = self.start_tx.send(true);
	}

	pub(crate) fn clone_start_tx(&self) -> watch::Sender<bool> {
		self.start_tx.clone()
	}
}

pub(crate) struct AudioStream {
	udp_socket: UdpSocket,
	audio_rx: SharedAudioReceiver,
	audio_wanted: AudioWanted,
	expected_peer: Arc<std::sync::Mutex<Option<SocketAddr>>>,
	stop: ShutdownManager<SessionShutdownReason>,
}

impl AudioStream {
	pub(crate) async fn new(
		config: AudioStreamConfig,
		address: String,
		audio_rx: SharedAudioReceiver,
		audio_wanted: AudioWanted,
		expected_peer: Arc<std::sync::Mutex<Option<SocketAddr>>>,
		stop: ShutdownManager<SessionShutdownReason>,
	) -> Result<Self, ()> {
		tracing::debug!("Initializing audio stream.");

		let udp_socket = UdpSocket::bind((address.as_str(), config.port))
			.await
			.map_err(|e| tracing::error!("Failed to bind to audio UDP socket: {e}"))?;

		tracing::debug!(
			"Listening for audio messages on {}",
			udp_socket
				.local_addr()
				.map_err(|e| tracing::warn!("Failed to get local address associated with audio socket: {e}"))?
		);

		Ok(Self {
			udp_socket,
			audio_rx,
			audio_wanted,
			expected_peer,
			stop,
		})
	}

	pub(crate) fn start(
		self,
		context: AudioStreamContext,
		keys_rx: SessionKeysReceiver,
	) -> Result<AudioStreamHandle, ()> {
		if context.qos {
			let _ = self.udp_socket.set_tos_v4(224);
		}

		let (start_tx, start_rx) = watch::channel(false);
		let (packet_tx, packet_rx) = mpsc::channel::<Vec<u8>>(64);

		spawn_handle_audio_packets(
			packet_rx,
			self.udp_socket,
			self.expected_peer,
			start_rx.clone(),
			self.stop.clone(),
		);

		AudioEncoder::spawn(
			context.packet_duration_ms,
			&context.audio_config.stream_config,
			self.audio_rx,
			self.audio_wanted,
			keys_rx,
			context.encrypt_audio,
			packet_tx,
			self.stop,
			start_rx,
		)?;

		Ok(AudioStreamHandle { start_tx })
	}
}

fn spawn_handle_audio_packets(
	mut packet_rx: mpsc::Receiver<Vec<u8>>,
	socket: UdpSocket,
	expected_peer: Arc<std::sync::Mutex<Option<SocketAddr>>>,
	mut start_rx: watch::Receiver<bool>,
	stop: ShutdownManager<SessionShutdownReason>,
) {
	// Acquire the delay token synchronously before spawning so
	// `wait_shutdown_complete` cannot return while the task still owns UDP 48000.
	let delay_stop = stop.delay_shutdown_token();
	tokio::spawn(async move {
		let _stop_token = stop.trigger_shutdown_token(SessionShutdownReason::AudioPacketHandlerStopped);
		let Ok(delay_stop) = delay_stop else {
			drop(socket);
			return;
		};

		let started = matches!(stop.wrap_cancel(start_rx.wait_for(|&started| started)).await, Ok(Ok(_)));
		if !started {
			tracing::debug!("Audio packet stream stopped before start.");
			drop(socket);
			drop(delay_stop);
			return;
		}

		let mut buf = [0u8; 1024];
		let mut client_address = None;

		while !stop.is_shutdown_triggered() {
			tokio::select! {
				packet = stop.wrap_cancel(packet_rx.recv()) => {
					match packet {
						Ok(Some(packet)) => {
							if let Some(addr) = client_address {
								match stop.wrap_cancel(socket.send_to(packet.as_slice(), addr)).await {
									Ok(Ok(_)) => {},
									Ok(Err(e)) => {
										tracing::warn!("Failed to send audio packet to client: {e}");
									},
									Err(_) => break,
								}
							}
						},
						Ok(None) => {
							tracing::debug!("Audio packet channel closed.");
							break;
						},
						Err(_) => break,
					}
				},

				message = stop.wrap_cancel(socket.recv_from(&mut buf)) => {
					let (len, address) = match message {
						Ok(Ok((len, address))) => (len, address),
						Ok(Err(e)) => {
							tracing::warn!("Failed to receive audio UDP message: {e}");
							break;
						},
						Err(_) => break,
					};

					if &buf[..len] == b"PING" {
						let expected = *expected_peer.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
						if !crate::peer_ip_matches(address, expected) {
							tracing::warn!("Ignored audio stream PING from unexpected peer {address}.");
							continue;
						}
						tracing::trace!("Received audio stream PING message from {address}.");
						client_address = Some(address);
					} else {
						tracing::warn!("Received unknown message on audio stream of length {len}.");
					}
				},
			}
		}

		tracing::debug!("Audio packet stream stopped.");
		// Release UDP 48000 before releasing the shutdown delay token so a
		// reconnect or takeover does not hit EADDRINUSE.
		drop(socket);
		drop(delay_stop);
	});
}

#[cfg(test)]
mod tests {
	use std::net::{IpAddr, Ipv4Addr};
	use std::sync::atomic::Ordering;
	use std::time::Duration;

	use super::*;
	use crate::session::SessionKeyData;
	use crate::session::compositor::bridge;
	use crate::session::stream::audio::encoder::{RTP_HEADER_SIZE, RTP_PAYLOAD_TYPE_AUDIO, RTP_PAYLOAD_TYPE_FEC};

	#[tokio::test]
	async fn udp_audio_stream_checks_expected_peer_and_streams_rtp_and_fec() {
		let (session_bridge, compositor_bridge) = bridge();
		let expected_peer = Arc::new(std::sync::Mutex::new(None));
		let stop = ShutdownManager::<SessionShutdownReason>::new();

		let stream = AudioStream::new(
			AudioStreamConfig { port: 0 },
			"127.0.0.1".to_string(),
			session_bridge.audio_rx,
			session_bridge.audio_wanted,
			Arc::clone(&expected_peer),
			stop.clone(),
		)
		.await
		.expect("bind audio socket");
		let server_addr = stream.udp_socket.local_addr().expect("local addr");

		let (_keys_tx, keys_rx) = watch::channel(SessionKeyData {
			remote_input_key: vec![0x5Au8; 16],
			remote_input_key_id: 7,
		});
		let handle = stream
			.start(
				AudioStreamContext {
					packet_duration_ms: 5,
					qos: false,
					audio_config: AudioConfig::default(),
					encrypt_audio: true,
				},
				keys_rx,
			)
			.expect("start audio stream");
		handle.trigger();

		// Wait briefly for encoder thread to mark audio_wanted.
		for _ in 0..40 {
			if compositor_bridge.audio_wanted.load(Ordering::Acquire) {
				break;
			}
			tokio::time::sleep(Duration::from_millis(5)).await;
		}
		assert!(compositor_bridge.audio_wanted.load(Ordering::Acquire));

		// A PING before expected_peer is set must be ignored.
		let client = UdpSocket::bind("127.0.0.1:0").await.expect("client socket");
		client.send_to(b"PING", server_addr).await.expect("send ping");
		let pcm_block = vec![0u8; 240 * 4 * 4]; // 4 packets of 5 ms stereo S16LE
		compositor_bridge.audio_tx.send(pcm_block.clone()).expect("send pcm");
		let mut rx_buf = [0u8; 2048];
		assert!(
			tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut rx_buf))
				.await
				.is_err(),
			"unexpected peer must not receive audio packets"
		);

		// A PING from a mismatched expected IP must also be ignored.
		*expected_peer.lock().unwrap() = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 9999));
		client.send_to(b"PING", server_addr).await.expect("send ping");
		compositor_bridge.audio_tx.send(pcm_block.clone()).expect("send pcm");
		assert!(
			tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut rx_buf))
				.await
				.is_err(),
			"mismatched peer IP must not receive audio packets"
		);

		// Once expected_peer matches the client's IP, PING registers the client and packets arrive.
		*expected_peer.lock().unwrap() = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 47984));
		client.send_to(b"PING", server_addr).await.expect("send ping");
		tokio::time::sleep(Duration::from_millis(20)).await;
		compositor_bridge.audio_tx.send(pcm_block).expect("send pcm");

		let mut data_count = 0usize;
		let mut fec_count = 0usize;
		for _ in 0..6 {
			let (len, from) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rx_buf))
				.await
				.expect("receive packet")
				.expect("udp recv");
			assert_eq!(from, server_addr);
			assert!(len > RTP_HEADER_SIZE);
			assert_eq!(rx_buf[0], 0x80);
			match rx_buf[1] {
				RTP_PAYLOAD_TYPE_AUDIO => data_count += 1,
				RTP_PAYLOAD_TYPE_FEC => fec_count += 1,
				other => panic!("unexpected RTP payload type {other}"),
			}
		}
		assert_eq!(data_count, 4);
		assert_eq!(fec_count, 2);

		let _ = stop.trigger_shutdown(SessionShutdownReason::UserStopped);
		tokio::time::timeout(Duration::from_secs(2), stop.wait_shutdown_complete())
			.await
			.expect("audio stream shuts down cleanly");
		assert!(!compositor_bridge.audio_wanted.load(Ordering::Acquire));
	}
}
