use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_shutdown::ShutdownManager;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::sync::watch;
use tokio_enet::{Event, Host, HostConfig, Packet, PacketMode, PeerState};

use self::{feedback::FeedbackCommand, input::InputHandler};
use crate::crypto::{decrypt, encrypt};
use crate::session::SessionContext;
use crate::session::SessionKeysReceiver;
use crate::session::compositor::{
	frame::{HdrMetadata, HdrModeState},
	input::CompositorInputEvent,
};
use crate::session::manager::SessionShutdownReason;
use crate::session::stream::audio::AudioStreamHandle;
use crate::session::stream::video::VideoStreamHandle;

mod feedback;
pub(crate) mod input;

/// Configuration for the control stream.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ControlStreamConfig {
	/// Port to use for streaming control data.
	pub port: u16,
}

impl Default for ControlStreamConfig {
	fn default() -> Self {
		Self { port: 47999 }
	}
}

const ENCRYPTION_TAG_LENGTH: usize = 16;
// Sequence number + tag + control message id.
/// The least time before a reliable control packet is sent again, in ms.
const CONTROL_RESEND_FLOOR_MS: u32 = 200;

const MINIMUM_ENCRYPTED_LENGTH: usize = 4 + ENCRYPTION_TAG_LENGTH + 4;

#[repr(u16)]
enum ControlMessageType {
	Encrypted = 0x0001,
	TerminationExtended = 0x0109,
	RumbleData = 0x010b,
	HdrMode = 0x010e,
	Ping = 0x0200,
	LossStats = 0x0201,
	FrameStats = 0x0204,
	InputData = 0x0206,
	RequestIdrFrame = 0x0302,
	InvalidateReferenceFrames = 0x0301,
	StartB = 0x0307,
	RumbleTriggers = 0x5500,
	SetMotionEvent = 0x5501,
	SetRgbLed = 0x5502,
	SetTriggerEffect = 0x5503,
}

impl TryFrom<u16> for ControlMessageType {
	type Error = ();

	fn try_from(v: u16) -> Result<Self, Self::Error> {
		match v {
			x if x == Self::Encrypted as u16 => Ok(Self::Encrypted),
			x if x == Self::TerminationExtended as u16 => Ok(Self::TerminationExtended),
			x if x == Self::RumbleData as u16 => Ok(Self::RumbleData),
			x if x == Self::HdrMode as u16 => Ok(Self::HdrMode),
			x if x == Self::Ping as u16 => Ok(Self::Ping),
			x if x == Self::LossStats as u16 => Ok(Self::LossStats),
			x if x == Self::FrameStats as u16 => Ok(Self::FrameStats),
			x if x == Self::InputData as u16 => Ok(Self::InputData),
			x if x == Self::RequestIdrFrame as u16 => Ok(Self::RequestIdrFrame),
			x if x == Self::InvalidateReferenceFrames as u16 => Ok(Self::InvalidateReferenceFrames),
			x if x == Self::StartB as u16 => Ok(Self::StartB),
			x if x == Self::RumbleTriggers as u16 => Ok(Self::RumbleTriggers),
			x if x == Self::SetMotionEvent as u16 => Ok(Self::SetMotionEvent),
			x if x == Self::SetRgbLed as u16 => Ok(Self::SetRgbLed),
			x if x == Self::SetTriggerEffect as u16 => Ok(Self::SetTriggerEffect),
			_ => Err(()),
		}
	}
}

#[derive(Debug)]
enum ControlMessage<'a> {
	Encrypted(EncryptedControlMessage),
	TerminationExtended,
	RumbleData,
	HdrMode,
	Ping,
	LossStats,
	FrameStats,
	InputData(&'a [u8]),
	RequestIdrFrame,
	InvalidateReferenceFrames {
		first: u32,
		last: u32,
	},
	StartB,
	RumbleTriggers,
	SetMotionEvent,
	/// From a client, type 0x5502 is not the host's "set RGB LED" but the
	/// state of one block of a frame that lost packets: how many packets
	/// were missing among those that had arrived, and whether the block
	/// could be rebuilt.
	FrameFecStatus {
		missing: u16,
		rebuilt: bool,
	},
	SetTriggerEffect,
}

impl<'a> ControlMessage<'a> {
	fn from_bytes(buffer: &'a [u8]) -> Result<Self, ()> {
		if buffer.len() < 4 {
			tracing::warn!(
				"Expected control message to have at least 4 bytes, got {}",
				buffer.len()
			);
			return Err(());
		}

		let length = u16::from_le_bytes(buffer[2..4].try_into().unwrap());
		if length as usize != buffer.len() - 4 {
			tracing::warn!(
				"Received incorrect packet length: expecting {length} bytes, but buffer says it should be {} bytes.",
				buffer.len() - 4
			);
			return Err(());
		}

		match u16::from_le_bytes(buffer[..2].try_into().unwrap()).try_into()? {
			ControlMessageType::Encrypted => {
				if buffer.len() < MINIMUM_ENCRYPTED_LENGTH {
					tracing::warn!(
						"Expected encrypted control message of at least {MINIMUM_ENCRYPTED_LENGTH} bytes, got buffer of {} bytes.",
						buffer.len()
					);
					return Err(());
				}

				let length = u16::from_le_bytes(buffer[2..4].try_into().unwrap());
				if (length as usize) < MINIMUM_ENCRYPTED_LENGTH {
					tracing::warn!(
						"Expected encrypted control message of at least {MINIMUM_ENCRYPTED_LENGTH} bytes, got reported length of {length} bytes."
					);
					return Err(());
				}

				let sequence_number = u32::from_le_bytes(buffer[4..8].try_into().unwrap());
				Ok(Self::Encrypted(EncryptedControlMessage {
					length,
					sequence_number,
					tag: buffer[8..8 + ENCRYPTION_TAG_LENGTH]
						.try_into()
						.map_err(|e| tracing::warn!("Failed to get tag from encrypted control message: {e}"))?,
					payload: buffer[8 + ENCRYPTION_TAG_LENGTH..].to_vec(),
				}))
			},
			ControlMessageType::Ping => Ok(Self::Ping),
			ControlMessageType::TerminationExtended => Ok(Self::TerminationExtended),
			ControlMessageType::RumbleData => Ok(Self::RumbleData),
			ControlMessageType::LossStats => Ok(Self::LossStats),
			ControlMessageType::FrameStats => Ok(Self::FrameStats),
			ControlMessageType::InputData => {
				if buffer.len() < 8 {
					tracing::warn!(
						"Expected input event message to have at least 8 bytes, got {}",
						buffer.len()
					);
					return Err(());
				}
				// Length of the input event, excluding the length itself.
				let length = u32::from_be_bytes(buffer[4..8].try_into().unwrap());
				if length as usize != buffer.len() - 8 {
					tracing::warn!(
						"Failed to interpret input event message: expected {length} bytes, but buffer has {} bytes left.",
						buffer.len() - 8
					);
					return Err(());
				}

				Ok(Self::InputData(&buffer[8..]))
			},
			ControlMessageType::InvalidateReferenceFrames => {
				// Body (after the 4-byte type/length header), little-endian:
				//   firstFrameIndex(4), reserved1(4), lastFrameIndex(4), reserved2[3](12)
				// The client asks the host to stop referencing frames in the
				// range [first, last]. If the body is malformed, invalidate from
				// frame 0 so the encoder safely falls back to a full IDR.
				let (first, last) = if buffer.len() >= 16 {
					(
						u32::from_le_bytes(buffer[4..8].try_into().unwrap()),
						u32::from_le_bytes(buffer[12..16].try_into().unwrap()),
					)
				} else {
					(0, u32::MAX)
				};
				Ok(Self::InvalidateReferenceFrames { first, last })
			},
			ControlMessageType::RequestIdrFrame => Ok(Self::RequestIdrFrame),
			ControlMessageType::StartB => Ok(Self::StartB),
			ControlMessageType::HdrMode => Ok(Self::HdrMode),
			ControlMessageType::RumbleTriggers => Ok(Self::RumbleTriggers),
			ControlMessageType::SetMotionEvent => Ok(Self::SetMotionEvent),
			ControlMessageType::SetRgbLed => {
				// `SS_FRAME_FEC_STATUS`, big-endian, after the 4-byte header:
				// frame index (4), highest received sequence number (2), next
				// contiguous (2), missing before the highest (2), total data
				// packets (2), total parity (2), received data (2), received
				// parity (2), parity percent, block index, block count. Moonlight
				// sends one for a block it rebuilt from parity and one for a
				// block it gave up on. A short body is a report of nothing.
				let field = |at: usize| {
					buffer
						.get(4 + at..6 + at)
						.map_or(0, |bytes| u16::from_be_bytes(bytes.try_into().unwrap()))
				};
				// Received against sent says nothing of what was lost: a block
				// is done as soon as enough of it has arrived, and the parity
				// still on its way then reads as missing.
				Ok(Self::FrameFecStatus {
					missing: field(8),
					rebuilt: field(14).saturating_add(field(16)) >= field(10),
				})
			},
			ControlMessageType::SetTriggerEffect => Ok(Self::SetTriggerEffect),
		}
	}
}

#[derive(Debug)]
struct EncryptedControlMessage {
	length: u16,
	sequence_number: u32,
	tag: [u8; 16],
	payload: Vec<u8>,
}

impl EncryptedControlMessage {
	fn as_bytes(&self) -> Vec<u8> {
		let mut buffer = Vec::with_capacity(self.length as usize);

		buffer.extend((ControlMessageType::Encrypted as u16).to_le_bytes());
		buffer.extend(self.length.to_le_bytes());
		buffer.extend(self.sequence_number.to_le_bytes());
		buffer.extend(self.tag);
		buffer.extend(&self.payload);

		buffer
	}
}

fn encode_control(key: &[u8], sequence_number: u32, payload: &[u8]) -> Result<Vec<u8>, ()> {
	let mut initialization_vector = [0u8; 12];
	initialization_vector[0..4].copy_from_slice(&sequence_number.to_le_bytes());
	initialization_vector[10] = b'H';
	initialization_vector[11] = b'C';

	if key.len() != 16 {
		tracing::warn!("Key length has {} bytes, but expected {} bytes.", key.len(), 16);
		return Err(());
	}

	let mut tag = [0u8; 16];
	let payload = encrypt(payload, key, &initialization_vector, &mut tag)
		.map_err(|e| tracing::warn!("Failed to encrypt control data: {e}"))?;

	if payload.is_empty() {
		tracing::warn!("Failed to encrypt control data.");
		return Err(());
	}

	let message = EncryptedControlMessage {
		length: std::mem::size_of::<u32>() as u16 // Sequence number.
			 + ENCRYPTION_TAG_LENGTH as u16   // Tag.
			 + payload.len() as u16, // Payload.
		sequence_number,
		tag,
		payload,
	};

	Ok(message.as_bytes())
}

/// Context passed to the control stream from Session.
#[derive(Clone)]
pub(crate) struct ControlStreamContext {
	pub keys_rx: SessionKeysReceiver,
	pub hdr: bool,
}

impl ControlStreamContext {
	/// Create a `ControlStreamContext` from a session context and the *effective*
	/// HDR flag reported by the compositor after launch.
	///
	/// `hdr_effective` may differ from `ctx.hdr` when the client requested HDR but
	/// the GPU does not support an HDR-capable DMA-BUF format (compositor falls back
	/// to SDR and reports `hdr = false` in `CompositorReady`).
	pub fn new(ctx: &SessionContext, hdr_effective: bool) -> Self {
		Self {
			keys_rx: ctx.keys.clone_rx().expect("session keys not initialized"),
			hdr: hdr_effective,
		}
	}
}

pub(crate) struct ControlStream {
	stop: ShutdownManager<SessionShutdownReason>,
	input_handler: InputHandler,
	host: Host,
}

/// Largest control-stream message Moonlight can send after ENet reassembly.
/// Control messages use a 16-bit length plus a 3-byte header (65,539 B max);
/// 128 KiB leaves room for protocol framing while blocking `tokio-enet`'s
/// 32 MiB fragment-reassembly OOM amplification.
const MAX_CONTROL_PACKET_SIZE: usize = 128 * 1024;
/// Total bytes allowed across all in-flight ENet fragment reassembly buffers
/// on the control peer.
const MAX_CONTROL_WAITING_DATA: usize = 256 * 1024;

impl ControlStream {
	pub fn new(
		config: ControlStreamConfig,
		address: String,
		input_tx: calloop::channel::Sender<CompositorInputEvent>,
		expected_peer: Arc<std::sync::Mutex<Option<SocketAddr>>>,
		stop_session_manager: ShutdownManager<SessionShutdownReason>,
	) -> Result<Self, ()> {
		let input_handler = InputHandler::new(input_tx, stop_session_manager.clone())?;

		let socket_address = SocketAddr::new(
			address
				.parse()
				.map_err(|e| tracing::warn!("Failed to parse address ({}): {e}", address))?,
			config.port,
		);

		let host_config = HostConfig {
			address: Some(socket_address),
			peer_count: 1,
			channel_limit: 0x30,
			..Default::default()
		};

		let mut host = Host::new(host_config).map_err(|e| tracing::error!("Failed to create enet host: {e}"))?;
		host.set_maximum_packet_size(MAX_CONTROL_PACKET_SIZE);
		host.set_maximum_waiting_data(MAX_CONTROL_WAITING_DATA);
		host.set_packet_filter(Some(Box::new(move |peer_addr, _packet| {
			let expected = *expected_peer.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
			if !crate::peer_ip_matches(peer_addr, expected) {
				tracing::trace!("Dropped control datagram from unexpected peer {peer_addr}");
				return false;
			}
			true
		})));

		tracing::debug!("Listening for control messages on {:?}", socket_address);

		Ok(Self {
			stop: stop_session_manager,
			input_handler,
			host,
		})
	}

	pub fn start(
		self,
		stream_timeout: u64,
		context: ControlStreamContext,
		video_handle: VideoStreamHandle,
		audio_handle: AudioStreamHandle,
		hdr_metadata_rx: watch::Receiver<HdrModeState>,
	) {
		let Self {
			stop: stop_session_manager,
			input_handler,
			host,
		} = self;

		// Acquire the delay token synchronously before spawning so
		// `wait_shutdown_complete` cannot return while the task still owns
		// UDP 47999.
		let delay_stop = stop_session_manager.delay_shutdown_token().ok();
		tokio::spawn(async move {
			run_control_loop(
				stream_timeout,
				host,
				video_handle,
				audio_handle,
				context,
				input_handler,
				stop_session_manager,
				delay_stop,
				hdr_metadata_rx,
			)
			.await;
		});
	}
}

/// Build the payload for an HDR mode control message (type 0x010e).
///
/// Format matches Sunshine's `control_hdr_mode_t`:
/// - u16 LE: message type (0x010e)
/// - u16 LE: payload length (1 + 30 = 31 bytes for metadata)
/// - u8: enabled (1 = HDR on, 0 = HDR off)
/// - SS_HDR_METADATA: 30 bytes (15 x u16 LE fields: display primaries,
///   white point, luminance, content light levels, padding). Populated
///   from the provided metadata, or zeroed when `metadata` is `None`.
fn build_hdr_mode_payload(enabled: bool, metadata: Option<&HdrMetadata>) -> Vec<u8> {
	let metadata_size = 30u16; // SS_HDR_METADATA: 15 x u16 fields
	let payload_len = 1 + metadata_size; // enabled byte + metadata
	let mut buf = Vec::with_capacity(4 + payload_len as usize);
	buf.extend((ControlMessageType::HdrMode as u16).to_le_bytes());
	buf.extend(payload_len.to_le_bytes());
	buf.push(if enabled { 1 } else { 0 });

	if let Some(m) = metadata {
		// Display primaries (RGB order).
		for &(x, y) in &m.display_primaries {
			buf.extend(x.to_le_bytes());
			buf.extend(y.to_le_bytes());
		}
		// White point.
		buf.extend(m.white_point.0.to_le_bytes());
		buf.extend(m.white_point.1.to_le_bytes());
		// Max display luminance (convert from 0.0001 cd/m² to nits).
		buf.extend(((m.max_luminance / 10000).min(u16::MAX as u32) as u16).to_le_bytes());
		// Min display luminance (0.0001 cd/m² maps to 1/10000th nit).
		buf.extend((m.min_luminance.min(u16::MAX as u32) as u16).to_le_bytes());
		// Content light levels (direct copy, already in nits).
		buf.extend(m.max_cll.to_le_bytes());
		buf.extend(m.max_fall.to_le_bytes());
		// maxFullFrameLuminance (not available from Wayland protocol).
		buf.extend(0u16.to_le_bytes());
		// Padding.
		buf.extend([0u8; 4]);
	} else {
		buf.extend(std::iter::repeat_n(0u8, metadata_size as usize));
	}

	buf
}

/// Build the payload for a termination extended control message.
///
/// The encrypted protocol uses V2 framing: `type(u16 LE) + length(u16 LE) + data`.
/// The client strips the length field after decryption (V2 → V1 conversion) and
/// then reads a 4-byte big-endian error code. Known NVST_DISCONN values are mapped
/// to client-side error constants (e.g. `0x80030023` → graceful termination).
fn build_termination_payload(error_code: u32) -> Vec<u8> {
	let payload_len = 4u16; // 4 bytes for error code.
	let mut buf = Vec::with_capacity(4 + payload_len as usize);
	buf.extend((ControlMessageType::TerminationExtended as u16).to_le_bytes());
	buf.extend(payload_len.to_le_bytes());
	buf.extend(error_code.to_be_bytes());
	buf
}

/// Send an encrypted control packet to the connected peer if it exists and is connected.
fn send_to_peer(
	host: &mut Host,
	peer_id: tokio_enet::PeerId,
	key: &[u8],
	sequence_number: u32,
	payload: &[u8],
	label: &str,
) {
	if let Ok(packet) = encode_control(key, sequence_number, payload)
		&& let Some(peer) = host.peer_mut(peer_id)
		&& peer.state() == PeerState::Connected
	{
		let _ = peer
			.send(0, Packet::new(packet.as_slice(), PacketMode::ReliableSequenced))
			.map_err(|e| tracing::warn!("Failed to send {label} to peer: {e}"));
	}
}

/// Build and send an HDR mode control message, then advance `sequence_number`.
fn send_hdr_state(
	host: &mut Host,
	peer_id: tokio_enet::PeerId,
	state: &HdrModeState,
	key: &[u8],
	sequence_number: &mut u32,
	label: &str,
) {
	let metadata = if state.enabled {
		Some(state.metadata.unwrap_or_else(HdrMetadata::fallback))
	} else {
		None
	};
	let payload = build_hdr_mode_payload(state.enabled, metadata.as_ref());
	send_to_peer(host, peer_id, key, *sequence_number, &payload, label);
	*sequence_number += 1;
	tracing::debug!("Sent HDR mode ({label}) to client: enabled={}", state.enabled);
}

/// Sliding 128-packet replay window over `u32` sequence numbers. Moonlight
/// shares one sequence counter across multiple ENet channels, which ENet only
/// orders per channel, so retransmissions on one channel can legitimately
/// arrive after newer packets on another channel.
#[derive(Default)]
struct ReplayWindow {
	highest: Option<u32>,
	bitmap: u128,
}

impl ReplayWindow {
	fn accepts(&self, seq: u32) -> bool {
		let Some(highest) = self.highest else {
			return true;
		};
		let ahead = seq.wrapping_sub(highest);
		if ahead > 0 && ahead < (1u32 << 31) {
			return true;
		}
		let behind = highest.wrapping_sub(seq);
		behind < 128 && (self.bitmap & (1u128 << behind)) == 0
	}

	fn record(&mut self, seq: u32) {
		let Some(highest) = self.highest else {
			self.highest = Some(seq);
			self.bitmap = 1;
			return;
		};
		let ahead = seq.wrapping_sub(highest);
		if ahead > 0 && ahead < (1u32 << 31) {
			self.bitmap = if ahead >= 128 { 1 } else { (self.bitmap << ahead) | 1 };
			self.highest = Some(seq);
		} else {
			let behind = highest.wrapping_sub(seq);
			if behind < 128 {
				self.bitmap |= 1u128 << behind;
			}
		}
	}
}

fn decrypt_client_control_packet(
	packet_data: &[u8],
	key: &[u8],
	replay_window: &mut ReplayWindow,
) -> Result<Vec<u8>, ()> {
	let control_message = ControlMessage::from_bytes(packet_data)?;
	let ControlMessage::Encrypted(message) = control_message else {
		tracing::warn!("Rejected unencrypted control message");
		return Err(());
	};

	if !replay_window.accepts(message.sequence_number) {
		tracing::warn!(
			seq = message.sequence_number,
			highest = ?replay_window.highest,
			"Rejected replayed or stale control message"
		);
		return Err(());
	}

	let mut initialization_vector = [0u8; 12];
	initialization_vector[0..4].copy_from_slice(&message.sequence_number.to_le_bytes());
	initialization_vector[10] = b'C';
	initialization_vector[11] = b'C';

	let decrypted = decrypt(&message.payload, key, &initialization_vector, &message.tag)
		.map_err(|e| tracing::warn!("Failed to decrypt control message: {:?}", e))?;

	if matches!(ControlMessage::from_bytes(&decrypted), Ok(ControlMessage::Encrypted(_))) {
		tracing::warn!("Rejected nested encrypted control message");
		return Err(());
	}

	replay_window.record(message.sequence_number);
	Ok(decrypted)
}

#[allow(clippy::too_many_arguments)]
async fn run_control_loop(
	stream_timeout: u64,
	mut host: Host,
	video_handle: VideoStreamHandle,
	audio_handle: AudioStreamHandle,
	mut context: ControlStreamContext,
	input_handler: InputHandler,
	stop_session_manager: ShutdownManager<SessionShutdownReason>,
	delay_stop: Option<async_shutdown::DelayShutdownToken<SessionShutdownReason>>,
	mut hdr_metadata_rx: watch::Receiver<HdrModeState>,
) {
	// Trigger session shutdown when the control stream stops.
	let _session_stop_token = stop_session_manager.trigger_shutdown_token(SessionShutdownReason::ControlStreamStopped);
	let Some(delay_stop) = delay_stop else {
		drop(host);
		return;
	};

	let mut stop_deadline = std::time::Instant::now() + std::time::Duration::from_secs(stream_timeout);

	// Create a channel over which we can receive feedback messages to send to the connected client.
	let (_feedback_tx, mut feedback_rx) = mpsc::channel::<FeedbackCommand>(10);

	// Sequence number of feedback messages.
	let mut sequence_number = 0u32;
	// Sliding replay window of client sequence numbers accepted under the current key.
	let mut replay_window = ReplayWindow::default();
	let mut send_hdr_mode = false;
	// Track which peer slot the client is connected to.
	let mut connected_peer: Option<tokio_enet::PeerId> = None;

	while !stop_session_manager.is_shutdown_triggered() {
		// Check if the timeout has passed.
		if std::time::Instant::now() > stop_deadline {
			tracing::info!(
				"Stopping because we haven't received a ping for {} seconds.",
				stream_timeout
			);
			break;
		}

		// Check for feedback messages.
		if let Ok(command) = feedback_rx.try_recv()
			&& let Some(peer_id) = connected_peer
		{
			tracing::debug!("Sending control feedback command: {command:?}");
			let payload = command.as_packet();
			let key = context.keys_rx.borrow().remote_input_key.clone();
			send_to_peer(&mut host, peer_id, &key, sequence_number, &payload, "feedback");
			sequence_number += 1;
		}

		match host
			.service(Duration::from_millis(10))
			.await
			.map_err(|e| tracing::error!("Failure in enet host: {e}"))
		{
			Ok(Some(Event::Connect { peer_id, .. })) => {
				if connected_peer.is_some() {
					tracing::warn!("Rejected additional control stream peer {peer_id:?}");
					host.disconnect_now(peer_id, 0);
					continue;
				}
				connected_peer = Some(peer_id);
				// `tokio-enet` sends a reliable packet again after no less
				// than this, where ENet proper goes by the round trip, and
				// its default is 5 s: 5, 10 and 20 s later, and at 30 s the
				// peer is given up. Four packets lost in a row on the way
				// to the client ended the session, on a link held to
				// 5 Mbit/s and on one losing 5% of its packets. At 200 ms
				// it is eight tries in the same 30 s.
				if let Some(peer) = host.peer_mut(peer_id) {
					peer.set_timeout(0, CONTROL_RESEND_FLOOR_MS, 0);
				}
			},
			Ok(Some(Event::Disconnect { peer_id, .. })) => {
				// The client is gone. End the session rather than waiting out the
				// ping timeout: the next client launches afresh and negotiates its
				// own resolution and codec instead of inheriting this one's.
				if connected_peer == Some(peer_id) {
					tracing::info!("Client disconnected from the control stream; stopping the session.");
					break;
				}
			},
			Ok(Some(Event::Receive {
				peer_id, ref packet, ..
			})) => {
				if connected_peer != Some(peer_id) {
					continue;
				}
				let decrypted = {
					if context.keys_rx.has_changed().unwrap_or(false) {
						replay_window = ReplayWindow::default();
					}
					let keys = context.keys_rx.borrow_and_update();
					match decrypt_client_control_packet(packet.data(), &keys.remote_input_key, &mut replay_window) {
						Ok(decrypted) => decrypted,
						Err(()) => continue,
					}
				};

				let control_message = match ControlMessage::from_bytes(&decrypted) {
					Ok(decrypted_message) => decrypted_message,
					Err(()) => continue,
				};
				tracing::trace!("Decrypted control message: {control_message:?}");

				match control_message {
					ControlMessage::Encrypted(_) => {
						tracing::warn!("Rejected nested encrypted control message");
						continue;
					},
					ControlMessage::RequestIdrFrame => {
						video_handle.request_idr_frame();
					},
					ControlMessage::InvalidateReferenceFrames { first, last } => {
						video_handle.invalidate_reference_frames(first, last);
					},
					ControlMessage::StartB => {
						video_handle.trigger();
						audio_handle.trigger();
						send_hdr_mode = context.hdr;
					},
					ControlMessage::Ping => {
						stop_deadline = std::time::Instant::now() + std::time::Duration::from_secs(stream_timeout);
						// The round trip ENet measures to this peer, from its own
						// pings: the way to the client is the one the video is on.
						let round_trip_ms = connected_peer
							.and_then(|peer_id| host.peer(peer_id))
							.map_or(0, |peer| peer.round_trip_time());
						video_handle.client_ping(round_trip_ms);
					},
					ControlMessage::FrameFecStatus { missing, rebuilt } => {
						video_handle.loss_report(missing, rebuilt);
					},
					ControlMessage::InputData(event) => {
						let _ = input_handler.handle_raw_input(event).await;
					},
					ControlMessage::HdrMode => {
						tracing::info!("Received HdrMode toggle from client");
					},
					skipped_message => {
						tracing::trace!("Skipped control message: {skipped_message:?}");
					},
				};
			},
			Ok(None) => (),
			Err(_) => break,
		}

		// Send HDR mode notification after the host.service() match to avoid double mutable borrow.
		if send_hdr_mode {
			send_hdr_mode = false;
			if let Some(peer_id) = connected_peer {
				let state = hdr_metadata_rx.borrow_and_update().clone();
				let key = context.keys_rx.borrow().remote_input_key.clone();
				tracing::info!("Informing client: HDR session");
				send_hdr_state(&mut host, peer_id, &state, &key, &mut sequence_number, "initial");
			}
		}

		// Check for HDR metadata updates from the video pipeline.
		if context.hdr
			&& hdr_metadata_rx.has_changed().unwrap_or(false)
			&& let Some(peer_id) = connected_peer
		{
			let state = hdr_metadata_rx.borrow_and_update().clone();
			let key = context.keys_rx.borrow().remote_input_key.clone();
			send_hdr_state(
				&mut host,
				peer_id,
				&state,
				&key,
				&mut sequence_number,
				"metadata update",
			);
		}
	}

	tracing::debug!("Control stream stopped.");

	// Notify the client of graceful termination before closing the connection.
	// NVST_DISCONN_SERVER_TERMINATED_CLOSED (0x80030023) is recognized by the
	// client as a graceful shutdown so it does not display an error.
	let termination_payload = build_termination_payload(0x80030023);
	if let Some(peer_id) = connected_peer {
		let key = context.keys_rx.borrow().remote_input_key.clone();
		send_to_peer(
			&mut host,
			peer_id,
			&key,
			sequence_number,
			&termination_payload,
			"termination",
		);
	}
	let _ = host.flush().await;

	// Explicitly drop the ENet host before the delay shutdown token
	// to ensure the socket is released before wait_shutdown_complete
	// returns. Without this, the next session's control stream may
	// fail to bind to the same port.
	drop(host);
	drop(delay_stop);
}

#[cfg(test)]
mod tests {
	use super::*;

	fn encrypt_client_packet(key: &[u8], seq: u32, payload: &[u8]) -> Vec<u8> {
		let mut iv = [0u8; 12];
		iv[0..4].copy_from_slice(&seq.to_le_bytes());
		iv[10] = b'C';
		iv[11] = b'C';
		let mut tag = [0u8; 16];
		let ciphertext = encrypt(payload, key, &iv, &mut tag).expect("encrypt");
		let msg = EncryptedControlMessage {
			length: (4 + ENCRYPTION_TAG_LENGTH + ciphertext.len()) as u16,
			sequence_number: seq,
			tag,
			payload: ciphertext,
		};
		msg.as_bytes()
	}

	#[test]
	fn short_input_data_packet_is_rejected_without_panicking() {
		for body_len in 0u16..4 {
			let mut packet = Vec::new();
			packet.extend((ControlMessageType::InputData as u16).to_le_bytes());
			packet.extend(body_len.to_le_bytes());
			packet.extend(std::iter::repeat_n(0u8, body_len as usize));
			assert!(ControlMessage::from_bytes(&packet).is_err());
		}
	}

	#[test]
	fn plaintext_and_nested_encrypted_control_packets_are_rejected() {
		let key = [0x42u8; 16];
		let mut window = ReplayWindow::default();
		let mut ping = Vec::new();
		ping.extend((ControlMessageType::Ping as u16).to_le_bytes());
		ping.extend(0u16.to_le_bytes());

		// Plaintext control packet must be rejected.
		assert!(decrypt_client_control_packet(&ping, &key, &mut window).is_err());

		// Valid encrypted Ping must succeed.
		let encrypted_ping = encrypt_client_packet(&key, 5, &ping);
		let decrypted =
			decrypt_client_control_packet(&encrypted_ping, &key, &mut window).expect("valid encrypted ping");
		assert!(matches!(
			ControlMessage::from_bytes(&decrypted),
			Ok(ControlMessage::Ping)
		));
		assert_eq!(window.highest, Some(5));

		// Replaying the same sequence number must be rejected.
		assert!(decrypt_client_control_packet(&encrypted_ping, &key, &mut window).is_err());

		// Unseen earlier sequence number within the window (cross-channel ENet
		// reordering) must be accepted once, then rejected on replay.
		let earlier_ping = encrypt_client_packet(&key, 3, &ping);
		assert!(decrypt_client_control_packet(&earlier_ping, &key, &mut window).is_ok());
		assert!(decrypt_client_control_packet(&earlier_ping, &key, &mut window).is_err());
		assert_eq!(window.highest, Some(5));

		// A forged high sequence number must not advance the replay window.
		let mut forged = encrypt_client_packet(&key, 500, &ping);
		let last_byte = forged.last_mut().expect("ciphertext byte");
		*last_byte ^= 0xff;
		assert!(decrypt_client_control_packet(&forged, &key, &mut window).is_err());
		assert_eq!(window.highest, Some(5));

		// Nested encrypted packet must be rejected without advancing the window.
		let nested = encrypt_client_packet(&key, 6, &encrypted_ping);
		assert!(decrypt_client_control_packet(&nested, &key, &mut window).is_err());
		assert_eq!(window.highest, Some(5));

		// Advancing more than 128 packets makes old unseen sequence numbers stale.
		let far_ahead = encrypt_client_packet(&key, 200, &ping);
		assert!(decrypt_client_control_packet(&far_ahead, &key, &mut window).is_ok());
		let stale = encrypt_client_packet(&key, 10, &ping);
		assert!(decrypt_client_control_packet(&stale, &key, &mut window).is_err());

		// u32 wraparound across u32::MAX -> 0 must keep accepting new packets.
		let mut wrap = ReplayWindow::default();
		assert!(decrypt_client_control_packet(&encrypt_client_packet(&key, u32::MAX, &ping), &key, &mut wrap).is_ok());
		assert!(decrypt_client_control_packet(&encrypt_client_packet(&key, 0, &ping), &key, &mut wrap).is_ok());
		assert!(decrypt_client_control_packet(&encrypt_client_packet(&key, u32::MAX, &ping), &key, &mut wrap).is_err());
	}

	#[tokio::test]
	async fn enet_packet_filter_blocks_unexpected_connect_before_slot_allocation() {
		let mut server = Host::new(HostConfig {
			address: Some("127.0.0.1:0".parse().expect("valid addr")),
			peer_count: 1,
			channel_limit: 4,
			..Default::default()
		})
		.expect("server host");
		let server_addr = server.local_addr().expect("server addr");

		// Only allow packets from a specific port so a spoofed/unexpected peer
		// cannot claim slot 0 with a raw COMMAND_CONNECT.
		let allowed_client = tokio::net::UdpSocket::bind("127.0.0.1:0")
			.await
			.expect("allowed socket");
		let allowed_addr = allowed_client.local_addr().expect("allowed addr");
		drop(allowed_client);

		server.set_maximum_packet_size(MAX_CONTROL_PACKET_SIZE);
		server.set_maximum_waiting_data(MAX_CONTROL_WAITING_DATA);
		server.set_packet_filter(Some(Box::new(move |peer_addr, _| peer_addr == allowed_addr)));

		// An unexpected peer sends a valid ENet COMMAND_CONNECT.
		let attacker = tokio::net::UdpSocket::bind("127.0.0.1:0")
			.await
			.expect("attacker socket");
		let mut connect = vec![0u8; 52];
		connect[0] = 0x8F;
		connect[1] = 0xFF;
		connect[4] = 0x82; // COMMAND_CONNECT | COMMAND_FLAG_ACKNOWLEDGE
		connect[5] = 0xFF;
		attacker.send_to(&connect, server_addr).await.expect("send connect");

		assert!(
			server
				.service(Duration::from_millis(25))
				.await
				.expect("service")
				.is_none()
		);
		assert_eq!(
			server.peer(tokio_enet::PeerId(0)).expect("slot 0").state(),
			tokio_enet::PeerState::Disconnected
		);
	}

	#[tokio::test]
	async fn enet_wildcard_socket_rejects_local_reuseaddr_port_hijack() {
		let server = Host::new(HostConfig {
			address: Some("0.0.0.0:0".parse().expect("valid addr")),
			peer_count: 1,
			channel_limit: 2,
			..Default::default()
		})
		.expect("server host");
		let port = server.local_addr().expect("server addr").port();

		let hijack = socket2::Socket::new(
			socket2::Domain::IPV4,
			socket2::Type::DGRAM,
			Some(socket2::Protocol::UDP),
		)
		.expect("socket");
		hijack.set_reuse_address(true).expect("reuseaddr");
		let target: SocketAddr = format!("127.0.0.1:{port}").parse().expect("loopback addr");
		assert!(
			hijack.bind(&target.into()).is_err(),
			"another socket with SO_REUSEADDR must not hijack the ENet control port"
		);
	}
}
