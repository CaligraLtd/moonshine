use quinn_udp::{Transmit, UdpSockRef, UdpSocketState};
use tokio::net::UdpSocket;

use super::shard_batch::ShardBatch;

/// Maximum payload of one UDP datagram (65535 minus IPv4/UDP headers).
/// A GSO batch is still one datagram: the kernel rejects anything larger
/// with EMSGSIZE before segmenting. IPv6 allows 20 more bytes; the IPv4
/// value is safe for both.
const MAX_UDP_PAYLOAD: usize = 65507;

/// Number of shards per GSO send: the kernel's segment-count cap or the
/// datagram-size cap, whichever binds first. Never zero, even for a shard
/// larger than a datagram (such a chunk fails at send time and falls back
/// to per-shard sends, which fail visibly instead of silently).
fn gso_segments_per_send(max_gso_segments: usize, shard_size: usize) -> usize {
	max_gso_segments
		.min(MAX_UDP_PAYLOAD.checked_div(shard_size).unwrap_or(0))
		.max(1)
}

/// UDP socket for the video stream, with Generic Segmentation Offload.
///
/// Wraps a `tokio::net::UdpSocket` and quinn-udp's `UdpSocketState` so shard
/// batches can be sent as GSO super-packets sized to the kernel's segment-count
/// and datagram-size caps. Batches exceeding a cap are split into chunks; chunks
/// the kernel rejects fall back to per-shard sends. Without GSO support, the
/// socket sends everything per-shard.
pub(crate) struct UdpGsoSocket {
	socket: UdpSocket,
	udp_state: UdpSocketState,
}

/// How many packets of a frame go out at once, and how many more each
/// `PACE` after that. A key frame of 2560x1664 at 45 Mbit/s is 430 to 530 kB,
/// 450 packets and their parity: sent in one burst, over a link that drops
/// one packet in twenty it almost never arrived whole, and the client asked
/// for another two to nine times a second. An ordinary frame at that bitrate
/// is about 100 packets and waits a millisecond or two.
const UNPACED_SHARDS: usize = 64;
const PACED_SHARDS: usize = 32;
const PACE: std::time::Duration = std::time::Duration::from_millis(1);
/// The most parts a frame's packets after the first burst are sent in.
const PACED_SENDS: usize = 4;
/// How many packets go out at once when the stream is held to a rate: few
/// enough for the queue of a link too slow for the stream.
const SLOW_SHARDS: usize = 8;

impl UdpGsoSocket {
	/// Bind a socket to `address:port` and initialize its GSO state.
	pub async fn new(address: &str, port: u16) -> Result<Self, ()> {
		let socket = UdpSocket::bind((address, port))
			.await
			.map_err(|e| tracing::error!("Failed to bind to UDP socket: {e}"))?;
		let udp_state = UdpSocketState::new(UdpSockRef::from(&socket))
			.map_err(|e| tracing::error!("Failed to initialize UDP socket state: {e}"))?;
		if udp_state.max_gso_segments() > 1 {
			tracing::debug!("GSO enabled, max segments: {}", udp_state.max_gso_segments());
		} else {
			tracing::debug!("GSO not available, using per-shard sends");
		}
		Ok(Self { socket, udp_state })
	}

	/// Local address the socket is bound to.
	pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
		self.socket.local_addr()
	}

	/// Apply QoS marking (IPv4 ToS) to sent packets.
	pub fn set_tos_v4(&self, tos: u32) -> std::io::Result<()> {
		self.socket.set_tos_v4(tos)
	}

	/// Receive a datagram (e.g. the client's `PING`).
	pub async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, std::net::SocketAddr)> {
		self.socket.recv_from(buf).await
	}

	/// Send a shard batch to `addr`.
	///
	/// Returns the number of chunks that fell back to per-shard sends because
	/// the kernel rejected the GSO send (0 on success).
	///
	/// GSO availability is re-checked on every call: quinn-udp disables it at
	/// runtime if the kernel or NIC rejects a segmented send.
	///
	/// `pace_bps` spreads the batch at that many bits a second; 0 leaves it
	/// to `UNPACED_SHARDS` and `PACED_SHARDS`.
	pub async fn send_batch(&self, batch: &ShardBatch, addr: std::net::SocketAddr, pace_bps: u32) -> u32 {
		if self.udp_state.max_gso_segments() > 1 {
			self.send_batch_gso(batch, addr, pace_bps).await
		} else {
			self.send_shards(batch.as_bytes(), batch.shard_size(), addr).await;
			0
		}
	}

	/// Send a batch as GSO chunks sized to the kernel's segment and datagram
	/// caps; a frame's batch routinely exceeds both. Uses `try_send` because
	/// `send` masks every error except `WouldBlock` as success, silently
	/// discarding the batch.
	async fn send_batch_gso(&self, batch: &ShardBatch, addr: std::net::SocketAddr, pace_bps: u32) -> u32 {
		let shard_size = batch.shard_size();
		if shard_size == 0 {
			return 0;
		}
		let segments_per_send = gso_segments_per_send(self.udp_state.max_gso_segments(), shard_size);

		// A frame goes out as fast as the socket takes it up to
		// `UNPACED_SHARDS`, and `PACED_SHARDS` every millisecond from there.
		// Held to a rate, it goes `SLOW_SHARDS` at a time with the wait
		// that many bytes take at that rate.
		// What is left after the first `UNPACED_SHARDS` goes in at most
		// `PACED_SENDS` parts, so that a large frame is still out well
		// inside a frame time: at a fixed 32 packets a millisecond, with a
		// sleep that takes nearer two, a frame of 280 packets took 14 ms of
		// the 16.7 there are, the frames behind it queued, and a key press
		// showed up to 2.2 s late.
		let shards = batch.as_bytes().len() / shard_size;
		let paced = shards
			.saturating_sub(UNPACED_SHARDS)
			.div_ceil(PACED_SENDS)
			.clamp(PACED_SHARDS, UNPACED_SHARDS);
		let segments_per_send = segments_per_send.min(if pace_bps > 0 { SLOW_SHARDS } else { paced });
		let mut sent_shards = 0;
		let mut failed_chunks = 0u32;
		let mut owed = std::time::Duration::ZERO;
		for chunk in batch.as_bytes().chunks(segments_per_send * shard_size) {
			if pace_bps > 0 {
				if !owed.is_zero() {
					tokio::time::sleep(owed).await;
				}
				owed = std::time::Duration::from_secs_f64(chunk.len() as f64 * 8.0 / f64::from(pace_bps));
			} else if sent_shards >= UNPACED_SHARDS {
				tokio::time::sleep(PACE).await;
			}
			sent_shards += chunk.len() / shard_size;
			let transmit = Transmit {
				destination: addr,
				ecn: None,
				contents: chunk,
				segment_size: Some(shard_size),
				src_ip: None,
			};
			let result = loop {
				match self.udp_state.try_send(UdpSockRef::from(&self.socket), &transmit) {
					// A frame burst can outrun the socket buffer; wait for it to
					// drain and resend the same chunk instead of degrading.
					Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
						self.socket.writable().await.ok();
					},
					other => break other,
				}
			};
			if let Err(e) = result {
				failed_chunks += 1;
				tracing::debug!("GSO send failed ({e}), falling back to per-shard sends for this chunk");
				self.send_shards(chunk, shard_size, addr).await;
			}
		}
		failed_chunks
	}

	/// Send a contiguous buffer of equal-sized shards as individual UDP packets.
	async fn send_shards(&self, bytes: &[u8], shard_size: usize, addr: std::net::SocketAddr) {
		if shard_size == 0 {
			return;
		}
		for shard in bytes.chunks(shard_size) {
			if let Err(e) = self.socket.send_to(shard, addr).await {
				tracing::warn!("Failed to send packet to client: {e}");
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn gso_segment_count_cap_binds() {
		// Payload cap (65507 / 100 = 655) is looser than the segment cap.
		assert_eq!(gso_segments_per_send(8, 100), 8);
	}

	#[test]
	fn gso_payload_cap_binds() {
		// 65507 / 2000 = 32, tighter than the kernel's 64-segment cap.
		assert_eq!(gso_segments_per_send(64, 2000), 32);
	}

	#[test]
	fn gso_boundary_shard_sizes() {
		assert_eq!(gso_segments_per_send(64, MAX_UDP_PAYLOAD), 1);
		assert_eq!(gso_segments_per_send(64, MAX_UDP_PAYLOAD - 1), 1);
		// A shard that cannot fit a datagram at all still yields 1, not 0.
		assert_eq!(gso_segments_per_send(64, MAX_UDP_PAYLOAD + 1), 1);
		assert_eq!(gso_segments_per_send(64, 0), 1);
	}

	#[test]
	fn gso_chunks_respect_kernel_limits() {
		// Shard counts chosen to force a partial final chunk.
		for (shard_count, shard_size) in [(250usize, 1404usize), (47, 1404), (100, 733)] {
			let segments = gso_segments_per_send(64, shard_size);
			let data = vec![0u8; shard_count * shard_size];
			for chunk in data.chunks(segments * shard_size) {
				assert_eq!(chunk.len() % shard_size, 0, "chunk must hold whole shards");
				assert!(chunk.len() <= MAX_UDP_PAYLOAD, "chunk must fit one datagram");
				assert!(chunk.len() / shard_size <= 64, "chunk must respect segment cap");
			}
		}
	}
}
