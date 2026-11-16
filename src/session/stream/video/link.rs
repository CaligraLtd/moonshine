//! The bitrate and the share of parity packets, by what the client says it
//! lost.
//!
//! GameStream leaves the bitrate to the client's settings, and Moonlight
//! never changes it: 45 Mbit/s over a link that passes 5 loses nine packets
//! in ten, no frame arrives whole, and the picture stops. What a host that
//! answers as Sunshine does hear is the state of every block of a frame
//! that lost packets (`SS_FRAME_FEC_STATUS`): how many packets it was sent
//! as, how many arrived, and whether that was enough to rebuild it. Counted
//! against what was sent, that tells a link too slow for the stream from
//! one that drops a packet now and then: the first loses a large share and
//! is given a lower bitrate, the second loses a few in a hundred and is
//! given more parity when a frame is lost to it. Packets that parity made
//! up for cost the picture nothing and change nothing: held to that as
//! well, a link losing 5% of its packets and no frame went to the lowest
//! bitrate and ten frames a second.
//!
//! Nothing else says it. To such a host Moonlight sends no periodic loss
//! report, only a ping, and a client that cannot use reference frame
//! invalidation asks for a key frame once and waits.

use std::{
	sync::atomic::{AtomicU32, Ordering},
	time::{Duration, Instant},
};

/// What the client's reports add up to between two looks, written by the
/// control stream and read by the encoder thread.
#[derive(Default)]
pub struct LossReports {
	lost_packets: AtomicU32,
	lost_frames: AtomicU32,
	reports: AtomicU32,
	pings: AtomicU32,
	/// The control channel's round trip at the last ping, in ms.
	round_trip_ms: AtomicU32,
	/// The rate the sender spreads a frame's packets at, in bits a second,
	/// or 0 for its own. The one thing here that goes the other way: from
	/// the encoder thread to the task that sends.
	pace_bps: AtomicU32,
}

impl LossReports {
	/// A block in which `missing` packets were skipped, rebuilt from parity
	/// or given up on.
	pub fn report(&self, missing: u16, rebuilt: bool) {
		self.reports.fetch_add(1, Ordering::AcqRel);
		self.lost_packets.fetch_add(u32::from(missing), Ordering::AcqRel);
		if !rebuilt {
			self.lost_frames.fetch_add(1, Ordering::AcqRel);
		}
	}

	/// The client's periodic ping came in: it is there, and the way back
	/// from it is open.
	pub fn ping(&self, round_trip_ms: u32) {
		self.pings.fetch_add(1, Ordering::AcqRel);
		self.round_trip_ms.store(round_trip_ms, Ordering::Release);
	}

	pub fn set_pace(&self, bits_a_second: u32) {
		self.pace_bps.store(bits_a_second, Ordering::Release);
	}

	pub fn pace(&self) -> u32 {
		self.pace_bps.load(Ordering::Acquire)
	}

	/// What came in since the last call.
	pub fn take(&self) -> Heard {
		Heard {
			lost_packets: self.lost_packets.swap(0, Ordering::AcqRel),
			lost_frames: self.lost_frames.swap(0, Ordering::AcqRel),
			reports: self.reports.swap(0, Ordering::AcqRel),
			pings: self.pings.swap(0, Ordering::AcqRel),
			round_trip_ms: self.round_trip_ms.load(Ordering::Acquire),
		}
	}
}

/// What the client sent between two looks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Heard {
	/// Packets missing from the blocks it reported.
	pub lost_packets: u32,
	/// Blocks it gave up on.
	pub lost_frames: u32,
	/// How many blocks it reported at all.
	pub reports: u32,
	pub pings: u32,
	/// The control channel's round trip at its last ping, in ms; 0 when
	/// none is known.
	pub round_trip_ms: u32,
}

/// How often the counts are judged.
const INTERVAL: Duration = Duration::from_secs(1);
/// The share of packets lost, in percent, from which the link is too slow
/// for the stream. A link losing 5% of its packets at random read 13.7% in
/// one second.
const HEAVY_PERCENT: u64 = 20;
/// The share of frames the client gave up on from which the link is too
/// slow, whatever the packets say: a report can be lost too.
const HEAVY_FRAMES_PERCENT: u64 = 20;
/// The share of frames lost, in percent, from which a link the stream was
/// cut on a moment ago is still full.
const STILL_FULL_FRAMES_PERCENT: u64 = 5;
/// What is kept of the bitrate when the link is too slow, and when a raise
/// after that was too much, in percent.
const HEAVY_KEEP_PERCENT: u64 = 60;
const BACK_OFF_KEEP_PERCENT: u64 = 85;
/// What a second without loss adds once `CLEAN_BEFORE_RAISE` have passed.
const RAISE_PERCENT: u64 = 115;
const CLEAN_BEFORE_RAISE: u32 = 3;
/// How long after a cut the bitrate stays under what it was cut from, and
/// by how much. Then it is tried again: a link held to 5 Mbit/s that was
/// freed waited this long before the stream began to climb.
///
/// Counted in seconds the stream used what it was held to (`BUSY_PERCENT`
/// of it), and a raise is made in such a second only. A second in which
/// little was sent loses nothing on any link: counted, a pause of ten
/// seconds in a scroll over a link held to 5 Mbit/s took the bitrate from
/// 5 to 11, and the scroll that followed lost 145 of 992 packets and was
/// cut to 1.4.
///
/// When it is over, what the link takes is asked with parity and not with
/// bitrate (`PROBE_RAISE_PERCENT`): all the parity there is goes on, which
/// is a quarter more on the wire, and the bitrate follows a quarter a second
/// for as long as nothing more is lost than usual and the round trip stays
/// what it was. What a full link drops of that, parity makes up for. Asked
/// with bitrate, each refusal was a second of lost frames and a key press
/// 800 ms late; asked half as often, a link that had been freed held a
/// scroll to 4.8 Mbit/s for 60 s.
const CONGESTION_MEMORY: u32 = 15;
const PROBE_RAISE_PERCENT: u64 = 125;
/// Points of packet loss over the usual from which a probe has found the
/// link's limit.
const PROBE_LOSS_MARGIN: f64 = 3.0;
/// What is kept above the bitrate a probe stopped at, in percent: none of
/// it to speak of, until the next probe.
const PROBE_FAILED_PERCENT: u64 = 111;
/// Seconds of parity alone before the bitrate first follows. The client's
/// reports are a second behind: stepping from the first second, a probe on
/// a link held to 5 Mbit/s went 3.1, 3.9, 4.9, 6.2 before the loss at 3.9
/// was heard, and five probes in six lost frames. A probe that failed is
/// remembered for `CEILING_MEMORY` busy seconds, or until the bitrate is
/// `PAST_CEILING_PERCENT` of where it stopped, and the steps are small
/// while it is.
const PROBE_CONFIRM_SECONDS: u32 = 2;
const CEILING_MEMORY: u32 = 60;
/// What a step adds while the last failed probe is remembered. A quarter
/// on top of half as much again in parity is 26% more than a link took a
/// moment ago, which is more than the parity makes up for: of six such
/// probes on a link held to 5 Mbit/s two lost three frames and more.
const PROBE_NEAR_RAISE_PERCENT: u64 = 110;
/// How many steps are that small.
const PROBE_NEAR_STEPS: u32 = 3;
/// How far over what it was when the probe began the round trip is when
/// the probe has filled the link: a quarter and 10 ms. The 60 s shortest
/// is no measure on a link held for minutes, where every second of it was
/// queued, and the client reports a tenth of what such a link drops: 14
/// packets of 500 in a second sent 35% over it.
const PROBE_QUEUED_PERCENT: u32 = 125;
const PROBE_QUEUED_MARGIN_MS: u32 = 10;
/// What a probe that failed after its seconds of parity alone keeps over
/// where it began, in percent: those seconds ran half as much again on
/// the wire, which is a quarter more bitrate at the usual parity, less a
/// twentieth.
const PROBE_GAIN_PERCENT: u64 = 118;
/// Busy seconds from a failed probe to the next. It costs packets that
/// parity makes up for, so it is asked sooner than a raise was.
const PROBE_MEMORY: u32 = 10;
/// Seconds after a probe fails in which what the client reports is still
/// the probe: its reports are a second behind. Judged as a link too slow,
/// the second after a probe from 3.1 Mbit/s cut the bitrate to 2.2.
const PROBE_ECHO_SECONDS: u32 = 2;
const PAST_CEILING_PERCENT: u64 = 150;
/// Seconds a probe goes on with the stream using less than it may: there
/// is then nothing to ask the link.
const PROBE_IDLE_SECONDS: u32 = 3;
/// The share of what the client asked for from which a probe that ran out
/// of stream ends at all of it.
const NEARLY_ALL_PERCENT: u64 = 80;
const BUSY_PERCENT: f64 = 70.0;
const UNDER_FAILED_PERCENT: u64 = 90;
/// Seconds a raise has to run clean before what follows is no longer laid
/// to it.
const RAISE_PROVEN_SECONDS: u32 = 5;
/// The share of packets lost from which a link is losing them at all.
const LOSSY_PERCENT: u64 = 1;
/// Parity is raised in these steps, to this much, and given back a step
/// after this many seconds without loss.
const PARITY_STEP: u8 = 15;
const PARITY_MAX: u8 = 50;
const CLEAN_BEFORE_LESS_PARITY: u32 = 10;
/// Seconds without a ping from the client, while frames go out, from which
/// the link passes nothing: there is then no report to count either. A
/// client that had gone was taken for a clean link, and its stream went
/// from 1 back to 45 Mbit/s over a link still held to 5.
const SILENT_SECONDS: u32 = 2;
/// Requests for a key frame in a second, two seconds running, from which
/// the stream is more than the link takes whatever the packet count says:
/// the client has nothing to decode from and the key frames are not
/// arriving either.
const KEY_FRAME_STORM: u32 = 2;
/// Key frames asked for with no report of a lost packet in the seconds
/// around them: the client is asking blind. Its reports are packets that
/// may be dropped, and ENet drops them itself when the way back to it looks
/// bad, which it does when the stream fills the link and the host's
/// acknowledgements are lost in it. A 45 Mbit/s stream spread evenly into a
/// link held to 5 brought no report in 35 s, one to three requests for a
/// key frame every 5 s, and then the client gave the connection up. Two
/// such requests within `BLIND_SPAN` seconds cut the bitrate to
/// `BLIND_KEEP_PERCENT`.
const BLIND_REQUESTS: u32 = 2;
const BLIND_SPAN: u32 = 6;
const BLIND_AFTER_QUIET_SECONDS: u32 = 2;
const BLIND_KEEP_PERCENT: u64 = 40;
/// How far over the shortest of the last `ROUND_TRIP_MEMORY` seconds the
/// control channel's round trip is when the way to the client is full:
/// half as much again, and 20 ms. A link that loses packets keeps its
/// round trip, and a full one queues what it passes. That is what tells
/// them apart where no report arrives. Against twice the shortest of the
/// whole session and 30 ms, a session 16 s old had 39 ms for its shortest,
/// from before ENet's figure had come down to the link's 14, and a queue
/// that read 75 to 103 ms never counted.
const QUEUED_PERCENT: u32 = 150;
const QUEUED_MARGIN_MS: u32 = 20;
const ROUND_TRIP_MEMORY: usize = 60;
/// The least time between two key frames. A client that did not get one
/// asks again at once, and each is the largest frame there is.
pub const KEY_FRAME_GAP: Duration = Duration::from_millis(250);
const PACE_OVER_PERCENT: f64 = 125.0;
/// How much of a second's bytes may be sent at once when the stream is held
/// under what the client asked for.
const BURST: Duration = Duration::from_millis(250);
/// The lowest bitrate, where the client asked for more.
const FLOOR_BPS: u32 = 1_000_000;
/// Nothing is judged this soon after the stream starts: the client is
/// still waiting for its first key frame.
const SETTLE: Duration = Duration::from_secs(2);

/// What changed, for the caller to apply and log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Change {
	pub bitrate_bps: u32,
	pub parity_percent: u8,
	pub sent: u32,
	pub lost: u32,
	pub frames: u32,
	pub lost_frames: u32,
	/// Nothing was heard from the client for `SILENT_SECONDS`.
	pub silent: bool,
	/// The control channel's round trip, and the shortest it has been.
	pub round_trip_ms: u32,
	pub shortest_round_trip_ms: u32,
}

pub struct LinkFollower {
	configured_bps: u32,
	base_parity: u8,
	/// Whether frames lost on a link that is not too slow are answered
	/// with more parity. Without it they are left alone.
	parity_steps: bool,
	bitrate_bps: u32,
	parity_percent: u8,
	started: Instant,
	since: Instant,
	sent: u32,
	lost: u32,
	frames: u32,
	lost_frames: u32,
	pings: u32,
	reports: u32,
	silent: u32,
	key_frames_asked: u32,
	/// Whether the second before this one had a storm of them.
	stormed: bool,
	/// Seconds since the client last reported a block, and how many
	/// seconds ago each key frame asked for in such a quiet was.
	quiet: u32,
	blind: Vec<u32>,
	/// The bitrate was raised since it was last cut.
	raised: bool,
	/// The control channel's round trip now and the shortest it has been,
	/// in ms; 0 when none is known.
	round_trip_ms: u32,
	shortest_round_trip_ms: u32,
	/// The round trip at the end of each of the last `ROUND_TRIP_MEMORY`
	/// seconds, once the stream had settled.
	round_trips: std::collections::VecDeque<u32>,
	/// Bytes that may be sent now, while the stream is held under what the
	/// client asked for, and when that was last added to.
	budget: f64,
	budget_at: Instant,
	clean: u32,
	/// Bytes sent on the wire this second.
	wire_bytes: u64,
	/// Seconds without loss in which the stream used what it is held to,
	/// and such seconds since the last raise.
	busy_clean: u32,
	since_raise: u32,
	/// What the bitrate was last cut from, and for how many more busy
	/// seconds it stays under that.
	failed: Option<(u32, u32)>,
	/// All the parity is on to ask what the link takes, and what it was
	/// before.
	probing: bool,
	parity_before_probe: u8,
	/// The bitrate the probe started at, clean busy seconds since it
	/// started or last raised the bitrate, and seconds it had no use.
	probe_from_bps: u32,
	probe_clean: u32,
	probe_idle: u32,
	/// Seconds left in which loss is a failed probe's and no reason to cut.
	probe_echo: u32,
	/// The round trip when the probe began, and the steps it has made.
	probe_round_trip_ms: u32,
	probe_steps: u32,
	/// Where the last probe that failed left the bitrate, and for how many
	/// more busy seconds that slows the next.
	ceiling: Option<(u32, u32)>,
	/// The share of packets lost in a second of use, in percent, smoothed.
	usual_loss: f64,
	/// The bitrate the last raise started from.
	worked_bps: u32,
}

impl LinkFollower {
	pub fn new(configured_bps: u32, base_parity: u8, parity_steps: bool, now: Instant) -> Self {
		Self {
			configured_bps,
			base_parity,
			parity_steps,
			bitrate_bps: configured_bps,
			parity_percent: base_parity,
			started: now,
			since: now,
			sent: 0,
			lost: 0,
			frames: 0,
			lost_frames: 0,
			pings: 0,
			reports: 0,
			silent: 0,
			key_frames_asked: 0,
			stormed: false,
			quiet: 0,
			blind: Vec::new(),
			raised: false,
			round_trip_ms: 0,
			shortest_round_trip_ms: 0,
			round_trips: std::collections::VecDeque::new(),
			budget: 0.0,
			budget_at: now,
			clean: 0,
			wire_bytes: 0,
			busy_clean: 0,
			since_raise: 0,
			failed: None,
			probing: false,
			parity_before_probe: base_parity,
			probe_from_bps: 0,
			probe_clean: 0,
			probe_idle: 0,
			probe_echo: 0,
			probe_round_trip_ms: 0,
			probe_steps: 0,
			ceiling: None,
			usual_loss: 0.0,
			worked_bps: configured_bps,
		}
	}

	pub fn bitrate_bps(&self) -> u32 {
		self.bitrate_bps
	}

	pub fn parity_percent(&self) -> u8 {
		self.parity_percent
	}

	/// A frame went out as `packets` packets, parity included.
	pub fn packets_sent(&mut self, packets: u32) {
		self.sent = self.sent.saturating_add(packets);
		self.frames += 1;
	}

	/// Bytes a second on the wire at the bitrate now: the encoder's, and
	/// the parity on top.
	fn wire_bytes_a_second(&self) -> f64 {
		f64::from(self.bitrate_bps) / 8.0 * f64::from(100 + u32::from(self.parity_percent)) / 100.0
	}

	/// The rate to spread a frame's packets at, in bits a second, while the
	/// stream is held under what the client asked for; 0 otherwise. A link
	/// too slow for the stream has a queue of some tens of packets, and a
	/// key frame is some hundreds: sent faster than the link, most of it is
	/// dropped whatever the bitrate, the client asks for another, and a key
	/// press over a link held to 5 Mbit/s showed 2 to 5 s late. At a
	/// quarter over what the stream is held to, a frame arrives whole and
	/// takes its time.
	pub fn pace_bps(&self) -> u32 {
		if self.bitrate_bps >= self.configured_bps {
			return 0;
		}
		(self.wire_bytes_a_second() * 8.0 * PACE_OVER_PERCENT / 100.0) as u32
	}

	/// Whether a frame may be coded and sent now. Always, at the bitrate
	/// the client asked for. Under it, the encoder alone does not hold the
	/// stream there: at its coarsest a 2560x1664 scroll is 15 to 19 kB a
	/// frame, 800 to 960 packets a second, against a target of 1 Mbit/s,
	/// and every frame the client loses is a key frame asked for. So frames
	/// are left out until what went out has had time to pass.
	pub fn may_send(&mut self, now: Instant) -> bool {
		if self.bitrate_bps >= self.configured_bps {
			self.budget = 0.0;
			self.budget_at = now;
			return true;
		}
		let rate = self.wire_bytes_a_second();
		let elapsed = now.saturating_duration_since(self.budget_at).as_secs_f64();
		self.budget_at = now;
		self.budget = (self.budget + rate * elapsed).min(rate * BURST.as_secs_f64());
		self.budget >= 0.0
	}

	/// Whether the stream is held under what the client asked for, and the
	/// bytes a second it may then send.
	pub fn held(&self) -> bool {
		self.bitrate_bps < self.configured_bps
	}

	pub fn allowance(&self) -> f64 {
		self.wire_bytes_a_second()
	}

	/// A frame went out as `bytes` on the wire.
	pub fn bytes_sent(&mut self, bytes: usize) {
		self.wire_bytes += bytes as u64;
		if self.bitrate_bps < self.configured_bps {
			self.budget -= bytes as f64;
		}
	}

	/// The client asked for a key frame.
	pub fn key_frame_asked(&mut self) {
		self.key_frames_asked += 1;
	}

	/// Keep `keep` percent of the bitrate. After a raise, no less than what
	/// ran clean before it: the raise is what failed, not all of it.
	fn cut(&mut self, keep: u64) {
		if std::mem::take(&mut self.probing) {
			self.parity_percent = self.parity_before_probe;
		}
		self.clean = 0;
		self.busy_clean = 0;
		let mut bitrate = scale(self.bitrate_bps, keep);
		if std::mem::take(&mut self.raised) {
			bitrate = bitrate.max(self.worked_bps.min(self.bitrate_bps));
		}
		self.failed = Some((CONGESTION_MEMORY, self.bitrate_bps));
		self.bitrate_bps = bitrate.max(self.floor());
	}

	fn floor(&self) -> u32 {
		FLOOR_BPS.min(self.configured_bps)
	}

	/// Take what the client reported since the last call, and judge the
	/// interval once it is over. `Some` when the bitrate or the parity
	/// changed.
	pub fn poll(&mut self, now: Instant, heard: Heard) -> Option<Change> {
		self.lost = self.lost.saturating_add(heard.lost_packets);
		self.lost_frames = self.lost_frames.saturating_add(heard.lost_frames);
		self.pings = self.pings.saturating_add(heard.pings);
		self.reports = self.reports.saturating_add(heard.reports);
		if heard.round_trip_ms > 0 {
			self.round_trip_ms = heard.round_trip_ms;
		}
		if now.saturating_duration_since(self.since) < INTERVAL {
			return None;
		}
		let (sent, lost, frames, lost_frames) = (self.sent, self.lost, self.frames, self.lost_frames);
		self.since = now;
		self.sent = 0;
		self.lost = 0;
		self.frames = 0;
		self.lost_frames = 0;
		let heard = std::mem::take(&mut self.pings) > 0;
		self.silent = if heard || sent == 0 { 0 } else { self.silent + 1 };
		let silent = self.silent >= SILENT_SECONDS;
		let asked = std::mem::take(&mut self.key_frames_asked);
		let busy = std::mem::take(&mut self.wire_bytes) as f64 >= self.wire_bytes_a_second() * BUSY_PERCENT / 100.0;
		self.quiet = if std::mem::take(&mut self.reports) > 0 {
			0
		} else {
			self.quiet + 1
		};
		for age in &mut self.blind {
			*age += 1;
		}
		self.blind.retain(|age| *age < BLIND_SPAN);
		if asked > 0 && self.quiet >= BLIND_AFTER_QUIET_SECONDS {
			self.blind.push(0);
		}
		let blind = self.blind.len() as u32 >= BLIND_REQUESTS;
		if blind {
			self.blind.clear();
		}
		let storming = asked >= KEY_FRAME_STORM;
		let storm = storming && std::mem::replace(&mut self.stormed, storming);
		self.stormed = storming;
		if sent == 0 || now.saturating_duration_since(self.started) < SETTLE {
			return None;
		}
		// The shortest is of the seconds before this one: a queue that has
		// just formed is not its own measure.
		self.shortest_round_trip_ms = self.round_trips.iter().copied().min().unwrap_or(0);
		if self.round_trip_ms > 0 {
			if self.round_trips.len() == ROUND_TRIP_MEMORY {
				self.round_trips.pop_front();
			}
			self.round_trips.push_back(self.round_trip_ms);
		}
		let before = (self.bitrate_bps, self.parity_percent);
		let lost_percent = u64::from(lost.min(sent)) * 100 / u64::from(sent);
		let lost_frames_percent = u64::from(lost_frames.min(frames)) * 100 / u64::from(frames.max(1));
		if busy && let Some((left, _)) = self.failed.as_mut() {
			*left -= 1;
			if *left == 0 {
				self.failed = None;
			}
		}
		// The client's reports show packets going missing at a rate parity
		// can make up for: a link that loses them, not one that is full.
		let lossy = (LOSSY_PERCENT..HEAVY_PERCENT).contains(&lost_percent);
		// Asked blind, with parity still to give: a link that loses packets
		// loses the client's reports too (ENet drops them itself on a way
		// back that looks bad). Cut at once, a link losing 5% of its
		// packets and nothing else went from 45 to 1 Mbit/s in 20 s; given
		// parity first, a link held to 5 Mbit/s showed one frame for 30 s.
		// A full link queues what it passes and a lossy one does not, so
		// the round trip says which.
		let queued = self.shortest_round_trip_ms > 0
			&& self.round_trip_ms * 100 > self.shortest_round_trip_ms * QUEUED_PERCENT + QUEUED_MARGIN_MS * 100;
		// And not after a raise: what the raise ran into is the link's
		// limit, where parity is more to send. Given it there, seven key
		// presses in a row showed 2.4 s late.
		// Where the round trip is known and no longer than it was, key
		// frames asked for with no loss reported are no sign of a full
		// link. A link losing 5% of its packets, at 45 Mbit/s with all the
		// parity there is and a round trip of 53 ms against 46, was cut to
		// 18 and then to 5 for three such requests, and the picture was
		// exact 5 s after motion stopped where it had been at once.
		let not_full = self.shortest_round_trip_ms > 0 && !queued;
		let storm_on_full = storm && !(not_full && lost_frames == 0);
		let blind_parity = blind
			&& !queued
			&& !self.raised
			&& self.failed.is_none()
			&& self.parity_steps
			&& self.parity_percent < PARITY_MAX;
		let probe_queued = self.probe_round_trip_ms > 0
			&& self.round_trip_ms * 100
				> self.probe_round_trip_ms * PROBE_QUEUED_PERCENT + PROBE_QUEUED_MARGIN_MS * 100;
		let probe_failed = self.probing
			&& (queued
				|| probe_queued
				|| lost_frames > 0
				|| storming
				|| blind
				|| silent
				|| lost_percent >= HEAVY_PERCENT
				|| lost_percent as f64 > self.usual_loss + PROBE_LOSS_MARGIN);
		if busy && !self.probing {
			self.usual_loss = self.usual_loss * 0.8 + lost_percent as f64 * 0.2;
		}
		let too_slow = if blind && !blind_parity && !not_full {
			Some(BLIND_KEEP_PERCENT)
		} else if silent || lost_percent >= HEAVY_PERCENT || lost_frames_percent >= HEAVY_FRAMES_PERCENT {
			Some(HEAVY_KEEP_PERCENT)
		} else {
			None
		};
		let echo = self.probe_echo > 0 && !silent;
		self.probe_echo = self.probe_echo.saturating_sub(1);
		if echo && (too_slow.is_some() || lost_frames > 0 || storm) {
			self.clean = 0;
		} else if probe_failed {
			// The link's limit, found with parity on top. Frames lost to
			// it take the last raise back; packets alone leave the bitrate,
			// which ran with a quarter more on the wire the second before.
			self.probing = false;
			self.parity_percent = self.parity_before_probe;
			self.raised = false;
			// The seconds of parity alone are what the link is known to
			// have passed. Kept at what the last seconds without loss
			// ran at, a probe from 3.7 Mbit/s on a link held to 5 settled
			// at 4.4, which is 5.3 with its parity, and was cut to 2.7
			// three seconds later.
			self.bitrate_bps = if self.probe_steps > 0 {
				scale(self.probe_from_bps, PROBE_GAIN_PERCENT).min(self.bitrate_bps)
			} else {
				self.probe_from_bps
			};
			self.ceiling = Some((CEILING_MEMORY, self.bitrate_bps));
			self.failed = Some((PROBE_MEMORY, scale(self.bitrate_bps, PROBE_FAILED_PERCENT)));
			self.probe_echo = PROBE_ECHO_SECONDS;
			self.clean = 0;
		} else if let Some(keep) = too_slow {
			self.cut(keep);
			// What a full link has no room for. Parity given for packets
			// lost before stayed on through the cut, and 4.3 Mbit/s with
			// half as much again in parity is 6.5 on a link of 5.
			self.parity_percent = self.base_parity;
		} else if blind_parity {
			self.clean = 0;
			self.parity_percent = (self.parity_percent + PARITY_STEP).min(PARITY_MAX);
		} else if lost_frames > 0 || storm {
			self.clean = 0;
			if self.raised && (lost_frames > 0 || storm_on_full) {
				// The raise since found the link's limit again.
				self.cut(BACK_OFF_KEEP_PERCENT);
			} else if self.failed.is_some() {
				// Cut within `CONGESTION_MEMORY` and still losing frames:
				// the link is full, and parity would be more to send. Left
				// alone here, a stream held to 4.3 to 5 Mbit/s on a link
				// of 5 lost frames for ten seconds with nothing done, and a
				// key press showed 2.5 s late.
				if storm_on_full || lost_frames_percent >= STILL_FULL_FRAMES_PERCENT {
					self.cut(BACK_OFF_KEEP_PERCENT);
				}
			} else if lossy && self.parity_steps && self.parity_percent < PARITY_MAX {
				// Frames lost, or key frames asked for again and again, on
				// a link that takes the bitrate and drops packets: more
				// parity gets them through. Less bitrate would lose as many.
				self.parity_percent = (self.parity_percent + PARITY_STEP).min(PARITY_MAX);
			} else if storm_on_full {
				self.cut(HEAVY_KEEP_PERCENT);
			}
		} else if !heard || asked > 0 {
			// Nothing lost that anyone reported, and nobody to report it.
			self.clean = 0;
		} else {
			self.clean += 1;
			// For `CONGESTION_MEMORY` after a cut the bitrate stays a
			// little under what failed. Without that it went 15% a second
			// past what a 5 Mbit/s link had just refused, and was cut
			// again every ten seconds.
			let limit = self.failed.map_or(self.configured_bps, |(_, failed)| {
				scale(failed, UNDER_FAILED_PERCENT).min(self.configured_bps)
			});
			let at_most = self.bitrate_bps >= self.configured_bps;
			if busy {
				if let Some((left, at)) = self.ceiling.as_mut() {
					*left -= 1;
					if *left == 0 || u64::from(self.bitrate_bps) * 100 >= u64::from(*at) * PAST_CEILING_PERCENT {
						self.ceiling = None;
					}
				}
			}
			if busy || at_most {
				self.busy_clean += 1;
				self.since_raise += 1;
				if self.since_raise >= RAISE_PROVEN_SECONDS {
					self.raised = false;
				}
			}
			let may_raise = busy && self.busy_clean >= CLEAN_BEFORE_RAISE && self.bitrate_bps < limit;
			if may_raise && self.failed.is_some() {
				self.worked_bps = self.bitrate_bps;
				self.bitrate_bps = scale(self.bitrate_bps, RAISE_PERCENT).min(limit);
				self.raised = true;
				self.since_raise = 0;
			} else if may_raise && !self.probing {
				self.probing = true;
				self.parity_before_probe = self.parity_percent;
				self.parity_percent = PARITY_MAX.max(self.parity_percent);
				self.probe_from_bps = self.bitrate_bps;
				self.probe_clean = 0;
				self.probe_idle = 0;
				self.probe_steps = 0;
				self.probe_round_trip_ms = self.round_trip_ms;
			} else if may_raise {
				self.probe_clean += 1;
				self.probe_idle = 0;
				let first = self.probe_steps == 0;
				let step = if self.ceiling.is_some() && self.probe_steps < PROBE_NEAR_STEPS {
					PROBE_NEAR_RAISE_PERCENT
				} else {
					PROBE_RAISE_PERCENT
				};
				if self.probe_clean >= if first { PROBE_CONFIRM_SECONDS } else { 1 } {
					self.probe_clean = 0;
					self.probe_steps += 1;
					self.worked_bps = self.bitrate_bps;
					self.bitrate_bps = scale(self.bitrate_bps, step).min(limit);
					self.raised = true;
					self.since_raise = 0;
				}
				if self.bitrate_bps >= self.configured_bps {
					self.probing = false;
					self.parity_percent = self.parity_before_probe;
				}
			} else if self.probing && !busy {
				// The stream has no use for what it may send, so there is
				// nothing to ask the link with. A probe left on here kept
				// 50% parity on a stream at 44.4 of 45 Mbit/s for a minute.
				self.probe_idle += 1;
				if self.probe_idle >= PROBE_IDLE_SECONDS {
					self.probing = false;
					self.parity_percent = self.parity_before_probe;
					if u64::from(self.bitrate_bps) * 100 >= u64::from(self.configured_bps) * NEARLY_ALL_PERCENT {
						self.bitrate_bps = self.configured_bps;
					}
				}
			} else if !self.probing && self.clean >= CLEAN_BEFORE_LESS_PARITY && self.parity_percent > self.base_parity
			{
				self.parity_percent = self.parity_percent.saturating_sub(PARITY_STEP).max(self.base_parity);
				self.clean = 0;
			}
		}
		if self.clean == 0 {
			self.busy_clean = 0;
		}
		(before != (self.bitrate_bps, self.parity_percent)).then_some(Change {
			bitrate_bps: self.bitrate_bps,
			parity_percent: self.parity_percent,
			sent,
			lost,
			frames,
			lost_frames,
			silent,
			round_trip_ms: self.round_trip_ms,
			shortest_round_trip_ms: self.shortest_round_trip_ms,
		})
	}
}

/// The quantiser a key frame is coded at, so that it is no larger than the
/// link takes in `KEY_FRAME_SPAN`.
///
/// Left to the rate control, a key frame of 2560x1664 is 400 to 530 kB
/// whatever the bitrate is held to: 90 ms of a 45 Mbit/s link and a second
/// of a 4 Mbit/s one. It is also the frame a client asks for when it has
/// lost one, on a link that has just shown it loses them. Over a link
/// losing 5% of its packets each was a few seconds at 8 to 20 frames a
/// second, and on the way back up after a cut one of 528 kB took the
/// bitrate from 33.5 to 7.0 Mbit/s. Coded coarser it is small, and the
/// frames after it bring the picture back within a few frame times.
#[derive(Default)]
pub struct KeyFrameQuantiser {
	/// The quantiser the last key frame was coded at, and what it came out
	/// as.
	last: Option<(u32, usize)>,
}

/// How much of the link a key frame may be, and the least and the most
/// that is taken to be.
const KEY_FRAME_SPAN: Duration = Duration::from_millis(50);
const KEY_FRAME_LEAST_BYTES: usize = 20_000;
const KEY_FRAME_MOST_BYTES: usize = 150_000;
/// Where the quantiser starts, on H.264's 0 to 51 scale, and the finest a
/// key frame is ever coded at.
const KEY_FRAME_FIRST_QUANTISER: u32 = 38;
const KEY_FRAME_FINEST_QUANTISER: u32 = 24;
/// Quantiser steps that halve a frame of a desktop, as `composer-video`
/// measured it for the VA-API encoder.
const QUANTISER_STEPS_PER_HALVING: f64 = 12.0;

impl KeyFrameQuantiser {
	/// The most bytes a key frame should be at `bitrate_bps`.
	pub fn target_bytes(bitrate_bps: u32) -> usize {
		((f64::from(bitrate_bps) / 8.0 * KEY_FRAME_SPAN.as_secs_f64()) as usize)
			.clamp(KEY_FRAME_LEAST_BYTES, KEY_FRAME_MOST_BYTES)
	}

	/// The quantiser to code the next key frame at for it to be `target`
	/// bytes: as much coarser or finer than the last as its size says.
	/// The target moves with the bitrate, and the key frame that follows a
	/// cut is the one that most has to fit.
	pub fn quantiser(&self, target: usize) -> u32 {
		let Some((quantiser, bytes)) = self.last else {
			return KEY_FRAME_FIRST_QUANTISER;
		};
		let steps = (bytes.max(1) as f64 / target.max(1) as f64).log2() * QUANTISER_STEPS_PER_HALVING;
		(f64::from(quantiser) + steps.round()).clamp(f64::from(KEY_FRAME_FINEST_QUANTISER), 51.0) as u32
	}

	/// A key frame coded at `quantiser` came out as `bytes`.
	pub fn learn(&mut self, quantiser: u32, bytes: usize) {
		self.last = Some((quantiser, bytes));
	}
}

/// Whether the frames of a stream held under what the client asked for are
/// coded soft: at the stream's size, with a quarter of the detail.
///
/// A link slower than the picture takes few frames of it: at 2 Mbit/s a
/// 2560x1664 scroll is 39 to 53 kB a frame at the coarsest quantiser, and
/// 268 to 300 of every 300 frames were left out. A scroll is read when it
/// stops, and a soft frame of it is a fraction of the size. The picture
/// goes soft after a second in which `SOFT_AFTER_LEFT_OUT` frames were
/// left out, and whole again when it has stopped changing for
/// `WHOLE_AFTER_REPEATS` frames, when the bitrate is the client's again,
/// or when a second of soft frames was little enough that whole ones
/// would fit (`WHOLE_COSTS` times as much).
pub struct SoftPicture {
	soft: bool,
	since: Instant,
	left_out: u32,
	bytes: u64,
	repeats: u32,
}

const SOFT_AFTER_LEFT_OUT: u32 = 10;
const WHOLE_AFTER_REPEATS: u32 = 3;
const WHOLE_COSTS: f64 = 3.0;

impl SoftPicture {
	pub fn new(now: Instant) -> Self {
		Self {
			soft: false,
			since: now,
			left_out: 0,
			bytes: 0,
			repeats: 0,
		}
	}

	/// A frame was left out for want of room.
	pub fn left_out(&mut self) {
		self.left_out += 1;
	}

	/// A frame went out as `bytes` on the wire.
	pub fn sent(&mut self, bytes: usize) {
		self.bytes += bytes as u64;
	}

	/// Whether the frame about to be coded is coded soft. `held` says the
	/// stream is under what the client asked for, and `allowance` is the
	/// bytes a second it may send.
	pub fn frame(&mut self, repeat: bool, held: bool, allowance: f64, now: Instant) -> bool {
		self.repeats = if repeat { self.repeats + 1 } else { 0 };
		if !held || self.repeats >= WHOLE_AFTER_REPEATS {
			self.soft = false;
			self.since = now;
			self.left_out = 0;
			self.bytes = 0;
			return false;
		}
		if now.saturating_duration_since(self.since) >= INTERVAL {
			if self.soft {
				if self.bytes as f64 * WHOLE_COSTS <= allowance * BUSY_PERCENT / 100.0 {
					self.soft = false;
				}
			} else if self.left_out >= SOFT_AFTER_LEFT_OUT {
				self.soft = true;
			}
			self.since = now;
			self.left_out = 0;
			self.bytes = 0;
		}
		self.soft
	}
}

/// A picture that has stopped changing, made finer a step at a time.
///
/// The compositor sends a still picture's last frame again and again. Left
/// to the rate control those repeats are coded as nothing, and the client
/// keeps the picture as coarse as the motion before it was: held to
/// 7.6 Mbit/s after a scroll, a 2560x1664 page stayed soft for 12 s, until
/// the bitrate was raised and the encoder's quantiser floor came down with
/// it. Each step codes the picture again at a finer quantiser, and waits
/// for what it sent to pass at the bitrate before the next.
#[derive(Default)]
pub struct StillPicture {
	/// The quantiser the picture the client has was last coded at.
	quantiser: Option<u32>,
	repeats: u32,
	next_at: Option<Instant>,
}

/// Repeats of a frame before it counts as a still picture, and the
/// quantiser it is brought down to.
const STILL_AFTER_REPEATS: u32 = 3;
const STILL_QUANTISER: u32 = 12;

impl StillPicture {
	/// A frame of new content went out, coded at `quantiser`.
	pub fn content(&mut self, quantiser: Option<u32>) {
		self.quantiser = quantiser;
		self.repeats = 0;
		self.next_at = None;
	}

	/// The frame is the one before again. `Some` is the quantiser to code
	/// it at; `None` leaves it to the encoder, which sends nothing much.
	pub fn repeat(&mut self, bitrate_bps: u32, now: Instant) -> Option<u32> {
		self.repeats += 1;
		let quantiser = self.quantiser?;
		if self.repeats < STILL_AFTER_REPEATS || quantiser <= STILL_QUANTISER || self.next_at.is_some_and(|at| now < at)
		{
			return None;
		}
		// Larger steps where the link takes the larger frame.
		let step = match bitrate_bps {
			20_000_000.. => 6,
			6_000_000.. => 4,
			_ => 2,
		};
		Some(quantiser.saturating_sub(step).max(STILL_QUANTISER))
	}

	/// A step went out at `quantiser` as `bytes`.
	pub fn refined(&mut self, quantiser: u32, bytes: usize, bitrate_bps: u32, now: Instant) {
		self.quantiser = Some(quantiser);
		self.next_at = Some(now + Duration::from_secs_f64(bytes as f64 * 8.0 / f64::from(bitrate_bps.max(1))));
	}
}

fn scale(bitrate_bps: u32, percent: u64) -> u32 {
	(u64::from(bitrate_bps) * percent / 100).min(u64::from(u32::MAX)) as u32
}

#[cfg(test)]
mod tests {
	use super::*;

	/// A stream of 60 frames a second, 10 packets a frame.
	struct Played {
		follower: LinkFollower,
		now: Instant,
		round_trip_ms: u32,
	}

	impl Played {
		fn new(configured_bps: u32) -> Self {
			let now = Instant::now();
			Self {
				follower: LinkFollower::new(configured_bps, 20, true, now),
				now,
				round_trip_ms: 12,
			}
		}

		fn settled(configured_bps: u32) -> Self {
			let mut played = Self::new(configured_bps);
			for _ in 0..3 {
				assert_eq!(played.second(0, 0), None);
			}
			played
		}

		/// A second in which `lost` of the 600 packets and `lost_frames` of
		/// the 60 frames were lost.
		fn second(&mut self, lost: u32, lost_frames: u32) -> Option<Change> {
			for _ in 0..60 {
				self.follower.packets_sent(10);
			}
			let wire = self.follower.wire_bytes_a_second() as usize;
			self.follower.bytes_sent(wire);
			self.follower.may_send(self.now + INTERVAL);
			self.now += INTERVAL;
			self.follower.poll(
				self.now,
				Heard {
					lost_packets: lost,
					lost_frames,
					reports: lost.min(1),
					pings: 10,
					round_trip_ms: self.round_trip_ms,
				},
			)
		}

		/// A second of a picture that hardly changes: two small frames.
		fn idle_second(&mut self) -> Option<Change> {
			for _ in 0..2 {
				self.follower.packets_sent(1);
			}
			self.follower.bytes_sent(2_000);
			self.now += INTERVAL;
			self.follower.poll(
				self.now,
				Heard {
					pings: 10,
					round_trip_ms: self.round_trip_ms,
					..Heard::default()
				},
			)
		}

		/// A second in which nothing came back from the client at all.
		fn silent_second(&mut self) -> Option<Change> {
			for _ in 0..60 {
				self.follower.packets_sent(10);
			}
			self.now += INTERVAL;
			self.follower.poll(self.now, Heard::default())
		}
	}

	/// 45 Mbit/s over a link that passes 5: most packets are lost until the
	/// bitrate is under the link, which takes five seconds.
	#[test]
	fn a_link_too_slow_for_the_stream_is_given_a_lower_bitrate() {
		let mut played = Played::settled(45_000_000);
		let mut rates = Vec::new();
		for _ in 0..5 {
			let change = played.second(530, 60).expect("a cut");
			assert_eq!(change.parity_percent, 20, "parity is no help to a full link");
			rates.push(change.bitrate_bps);
		}
		assert_eq!(rates, [27_000_000, 16_200_000, 9_720_000, 5_832_000, 3_499_200]);
		// Clean from there: three seconds, and then a little more each second.
		for _ in 0..2 {
			assert_eq!(played.second(0, 0), None);
		}
		assert_eq!(played.second(0, 0).expect("a raise").bitrate_bps, 4_024_080);
		assert_eq!(played.second(0, 0).expect("a raise").bitrate_bps, 4_627_692);
		// The raise that finds the link full again is taken back to what
		// ran before it, and for a while the bitrate stays under what failed.
		let back = played.second(3, 2).expect("a step back");
		assert_eq!((back.bitrate_bps, back.parity_percent), (4_024_080, 20));
		for _ in 0..2 {
			assert_eq!(played.second(0, 0), None);
		}
		assert_eq!(played.second(0, 0).expect("a raise").bitrate_bps, 4_164_922);
		for _ in 0..10 {
			assert_eq!(played.second(0, 0), None, "nine tenths of what failed");
		}
		// Fifteen seconds on it is asked for more, with parity first.
		let mut later = Vec::new();
		for _ in 0..4 {
			later.extend(played.second(0, 0));
		}
		assert_eq!(
			later.first().map(|change| (change.bitrate_bps, change.parity_percent)),
			Some((4_164_922, 50))
		);
		assert!(later.last().is_some_and(|change| change.bitrate_bps > 4_627_692));
	}

	/// A second in which little is sent loses nothing on any link. It is
	/// no reason for more, and no time off what the link last refused.
	#[test]
	fn a_pause_in_the_stream_raises_nothing() {
		let mut played = Played::settled(45_000_000);
		for _ in 0..5 {
			played.second(530, 60).expect("a cut");
		}
		for _ in 0..60 {
			assert_eq!(played.idle_second(), None);
		}
		assert_eq!(played.follower.bitrate_bps(), 3_499_200);
		// In use again: up to nine tenths of what failed, as before the
		// pause, and no further.
		let mut rates = Vec::new();
		for _ in 0..10 {
			rates.extend(played.second(0, 0).map(|change| change.bitrate_bps));
		}
		assert_eq!(rates, [4_024_080, 4_627_692, 5_248_800]);
	}

	/// After the hold, what the link takes is asked with parity: all of it
	/// on, and the bitrate after it. A link that is still full drops some
	/// of that and loses no frame, and the bitrate stays.
	#[test]
	fn a_link_is_asked_for_more_with_parity() {
		let mut played = Played::settled(45_000_000);
		for _ in 0..5 {
			played.second(530, 60).expect("a cut");
		}
		let mut last = None;
		for _ in 0..40 {
			if let Some(change) = played.second(0, 0) {
				last = Some(change);
				if change.parity_percent == 50 {
					break;
				}
			}
		}
		let probe = last.expect("a probe");
		assert_eq!((probe.bitrate_bps, probe.parity_percent), (5_248_800, 50));
		// Still full: an eighth of the packets, and parity made up for them.
		let stopped = played.second(75, 0).expect("the probe ends");
		assert_eq!((stopped.bitrate_bps, stopped.parity_percent), (5_248_800, 20));
		for _ in 0..9 {
			assert_eq!(played.second(0, 0), None, "held until the next probe");
		}
		// Freed: the next probe loses nothing and the bitrate follows, a
		// tenth a second while the failed probe is remembered and then a
		// quarter, to what the client asked for.
		let mut rates = Vec::new();
		for _ in 0..30 {
			rates.extend(
				played
					.second(0, 0)
					.map(|change| (change.bitrate_bps, change.parity_percent)),
			);
		}
		assert_eq!(rates[0], (5_248_800, 50));
		assert_eq!(rates[1], (5_773_680, 50));
		assert!(rates.len() <= 20, "{}", rates.len());
		assert_eq!(rates.last(), Some(&(45_000_000, 20)));
	}

	/// A probe that raised the bitrate and then lost packets settles on
	/// what the link passed, and the next one waits two seconds between
	/// steps: the client's reports are a second behind.
	#[test]
	fn a_probe_that_fails_settles_on_what_the_link_passed() {
		let mut played = Played::settled(45_000_000);
		for _ in 0..5 {
			played.second(530, 60).expect("a cut");
		}
		// To the probe, through its two seconds of parity alone, to its
		// first step.
		let mut stepped = None;
		for _ in 0..40 {
			if let Some(change) = played.second(0, 0)
				&& change.parity_percent == 50
				&& change.bitrate_bps > 5_248_800
			{
				stepped = Some(change.bitrate_bps);
				break;
			}
		}
		assert_eq!(stepped, Some(6_561_000));
		// The step is what the link refuses.
		let stopped = played.second(90, 1).expect("the probe ends");
		assert_eq!(stopped.parity_percent, 20);
		assert!(
			(5_248_800..6_561_000).contains(&stopped.bitrate_bps),
			"between where it started and where it failed: {}",
			stopped.bitrate_bps
		);
		let held = stopped.bitrate_bps;
		// The next probe finds the same with parity alone, and the
		// bitrate does not move.
		let mut probes = 0;
		for _ in 0..40 {
			match played.second(0, 0) {
				Some(change) if change.parity_percent == 50 => {
					probes += 1;
					let ended = played.second(75, 0).expect("the probe ends");
					assert_eq!((ended.bitrate_bps, ended.parity_percent), (held, 20));
				},
				Some(change) => assert_eq!(change.bitrate_bps, held),
				None => {},
			}
		}
		assert!(probes >= 2, "{probes}");
	}

	/// On a link held for minutes the round trip is the sign: the client
	/// reports a tenth of what such a link drops. A probe that lengthens it
	/// ends in its seconds of parity alone, and the bitrate stays.
	#[test]
	fn a_probe_that_lengthens_the_round_trip_ends_without_a_step() {
		let mut played = Played::settled(45_000_000);
		played.round_trip_ms = 60;
		for _ in 0..5 {
			played.second(530, 60).expect("a cut");
		}
		let mut probe = None;
		for _ in 0..40 {
			if let Some(change) = played.second(0, 0)
				&& change.parity_percent == 50
			{
				probe = Some(change.bitrate_bps);
				break;
			}
		}
		let held = probe.expect("a probe");
		played.round_trip_ms = 90;
		let ended = played.second(0, 0).expect("the probe ends");
		assert_eq!((ended.bitrate_bps, ended.parity_percent), (held, 20));
	}

	/// Frames left out for a second make the picture soft, and it is whole
	/// again when it stops, or when whole frames would fit.
	#[test]
	fn a_picture_the_link_takes_few_frames_of_goes_soft() {
		let start = Instant::now();
		let mut soft = SoftPicture::new(start);
		let allowance = 250_000.0;
		let now = std::cell::Cell::new(start);
		let second = |soft: &mut SoftPicture, left_out: u32, bytes: usize| {
			for _ in 0..left_out {
				soft.left_out();
			}
			soft.sent(bytes);
			now.set(now.get() + INTERVAL);
			soft.frame(false, true, allowance, now.get())
		};
		assert!(!second(&mut soft, 3, 240_000), "a few left out is not it");
		assert!(second(&mut soft, 50, 240_000));
		assert!(second(&mut soft, 0, 200_000), "soft frames that fill the link stay");
		assert!(!second(&mut soft, 0, 40_000), "few enough that whole ones fit");
		assert!(second(&mut soft, 50, 240_000));
		// Stopped: the third repeat is coded whole.
		assert!(soft.frame(true, true, allowance, now.get()));
		assert!(soft.frame(true, true, allowance, now.get()));
		assert!(!soft.frame(true, true, allowance, now.get()));
		// And never at the bitrate the client asked for.
		assert!(second(&mut soft, 50, 240_000));
		assert!(!soft.frame(false, false, allowance, now.get()));
	}

	/// A probe with nothing to send asks the link nothing, and ends.
	#[test]
	fn a_probe_ends_when_the_stream_has_no_use_for_it() {
		let mut played = Played::settled(45_000_000);
		for _ in 0..5 {
			played.second(530, 60).expect("a cut");
		}
		let mut probing = false;
		for _ in 0..40 {
			if played.second(0, 0).is_some_and(|change| change.parity_percent == 50) {
				probing = true;
				break;
			}
		}
		assert!(probing);
		assert_eq!(played.idle_second(), None);
		assert_eq!(played.idle_second(), None);
		let ended = played.idle_second().expect("the probe ends");
		assert_eq!((ended.bitrate_bps, ended.parity_percent), (5_248_800, 20));
	}

	/// The reports are unreliable packets on the same link. A fifth of the
	/// frames given up on is a link too slow, with few packets counted.
	#[test]
	fn frames_given_up_on_say_it_where_the_packet_count_does_not() {
		let mut played = Played::settled(45_000_000);
		let change = played.second(20, 15).expect("a cut");
		assert_eq!(change.bitrate_bps, 27_000_000);
	}

	/// A link that drops a packet now and then loses a few in a hundred
	/// whatever the bitrate: it gets more parity, and keeps its bitrate.
	#[test]
	fn a_link_that_loses_packets_is_given_more_parity() {
		let mut played = Played::settled(20_000_000);
		let change = played.second(30, 2).expect("more parity");
		assert_eq!((change.bitrate_bps, change.parity_percent), (20_000_000, 35));
		let change = played.second(30, 1).expect("more parity");
		assert_eq!((change.bitrate_bps, change.parity_percent), (20_000_000, 50));
		// Packets lost and every frame rebuilt: nothing to do, for as long
		// as it lasts.
		for _ in 0..5 {
			assert_eq!(played.second(30, 0), None);
		}
		// With all the parity there is, a frame lost now and then is what
		// the link costs: less bitrate would lose as many.
		assert_eq!(played.second(30, 1), None);
		// Ten seconds with no frame lost give a step of parity back.
		let mut changes = Vec::new();
		for _ in 0..11 {
			changes.extend(played.second(0, 0));
		}
		assert_eq!(
			changes.last().map(|change| (change.bitrate_bps, change.parity_percent)),
			Some((20_000_000, 35))
		);
	}

	/// A clean link changes nothing, from the first second on, and nor does
	/// a packet that parity made up for once in a minute.
	#[test]
	fn a_clean_link_and_a_stray_loss_change_nothing() {
		let mut played = Played::new(45_000_000);
		assert_eq!(played.second(300, 30), None, "the stream is still starting");
		for _ in 0..60 {
			assert_eq!(played.second(0, 0), None);
		}
		assert_eq!(played.second(1, 0), None);
	}

	/// A link that passes nothing brings no report back either. Two seconds
	/// without the client's ping is a link too slow, and no silence is a
	/// reason to send more.
	#[test]
	fn a_client_that_says_nothing_is_not_a_clean_link() {
		let mut played = Played::settled(45_000_000);
		assert_eq!(played.silent_second(), None);
		let change = played.silent_second().expect("a cut");
		assert!(change.silent);
		assert_eq!(change.bitrate_bps, 27_000_000);
		assert_eq!(played.second(0, 0), None);
		for _ in 0..5 {
			let change = played.silent_second();
			assert!(change.is_none_or(|change| change.bitrate_bps < 27_000_000));
		}
	}

	/// Held under what the client asked for, the stream sends what the
	/// bitrate and its parity allow and leaves the other frames out.
	#[test]
	fn frames_are_left_out_while_the_stream_is_held_down() {
		let mut played = Played::settled(8_000_000);
		assert!(played.follower.may_send(played.now));
		played.follower.bytes_sent(1_000_000);
		assert!(
			played.follower.may_send(played.now),
			"nothing is held at the asked bitrate"
		);

		assert_eq!(played.follower.pace_bps(), 0, "and nothing is spread out");
		played.second(530, 60).expect("a cut to 4.8 Mbit/s");
		// 4.8 Mbit/s, its 20% parity, and a quarter over that.
		assert_eq!(played.follower.pace_bps(), 7_200_000);
		// 4.8 Mbit/s and 20% parity is 720 kB a second.
		let mut now = played.now;
		let mut sent = 0;
		for _ in 0..600 {
			now += Duration::from_millis(1000 / 60);
			if played.follower.may_send(now) {
				played.follower.bytes_sent(18_000);
				sent += 1;
			}
		}
		// 9.6 s: 6.9 MB and the burst the budget starts with, 394 frames
		// of 18 kB, of the 600 offered.
		assert!((384..=396).contains(&sent), "{sent}");
	}

	/// Without the parity steps, frames lost on a link that takes the
	/// bitrate change nothing.
	#[test]
	fn a_few_lost_frames_change_nothing_without_the_parity_steps() {
		let now = Instant::now();
		let mut played = Played {
			follower: LinkFollower::new(45_000_000, 20, false, now),
			now,
			round_trip_ms: 12,
		};
		for _ in 0..3 {
			assert_eq!(played.second(0, 0), None);
		}
		for _ in 0..20 {
			assert_eq!(played.second(30, 4), None);
		}
		assert_eq!(played.second(530, 60).expect("a cut").bitrate_bps, 27_000_000);
	}

	/// Key frames asked for again and again, with no frame reported lost
	/// and a round trip well over what it was: the second second of it is
	/// a link that does not take the stream.
	#[test]
	fn key_frames_asked_for_two_seconds_running_cut_the_bitrate() {
		let mut played = Played::settled(45_000_000);
		played.round_trip_ms = 60;
		for _ in 0..3 {
			played.follower.key_frame_asked();
		}
		assert_eq!(played.second(3, 0), None, "one second of it is a loss and no more");
		for _ in 0..3 {
			played.follower.key_frame_asked();
		}
		assert_eq!(played.second(3, 0).expect("a cut").bitrate_bps, 27_000_000);

		// On a link that loses a packet in twenty the same requests are
		// for frames the loss took, and what helps is parity.
		let mut played = Played::settled(45_000_000);
		for _ in 0..2 {
			for _ in 0..3 {
				played.follower.key_frame_asked();
			}
			let change = played.second(30, 0);
			assert!(change.is_none_or(|change| change.bitrate_bps == 45_000_000));
		}
		assert_eq!(played.follower.parity_percent(), 35);
		// One request a second is how every lost frame is answered.
		let mut played = Played::settled(45_000_000);
		for _ in 0..5 {
			played.follower.key_frame_asked();
			assert_eq!(played.second(30, 0), None);
		}
	}

	/// Key frames asked for and no block reported: the client's reports are
	/// not getting through, and the stream is why. Two such requests in six
	/// seconds cut the bitrate hard; one is a stray.
	#[test]
	fn key_frames_asked_for_blind_cut_the_bitrate_hard() {
		let mut played = Played::settled(45_000_000);
		played.follower.key_frame_asked();
		assert_eq!(played.second(0, 0), None);
		assert_eq!(played.second(0, 0), None);
		assert_eq!(played.second(0, 0), None);
		played.follower.key_frame_asked();
		// Parity first, twice.
		let change = played.second(0, 0).expect("more parity");
		assert_eq!((change.bitrate_bps, change.parity_percent), (45_000_000, 35));
		let mut asked_blind = |played: &mut Played| {
			played.follower.key_frame_asked();
			assert_eq!(played.second(0, 0), None);
			played.follower.key_frame_asked();
			played.second(0, 0).expect("a change")
		};
		let change = asked_blind(&mut played);
		assert_eq!((change.bitrate_bps, change.parity_percent), (45_000_000, 50));
		// With no more parity to give and the round trip what it was, the
		// link is not full, and less bitrate would lose as many packets.
		for _ in 0..6 {
			played.follower.key_frame_asked();
			assert_eq!(played.second(0, 0), None);
		}
		// With a queue on it, it is.
		played.round_trip_ms = 60;
		assert_eq!(asked_blind(&mut played).bitrate_bps, 18_000_000);
		assert_eq!(asked_blind(&mut played).bitrate_bps, 7_200_000);

		// With the round trip well over what it was, the link is full and
		// parity is no help: the bitrate at once. 75 ms against 14 is a
		// queue, and so it is against 39.
		for shortest in [14, 39] {
			let mut played = Played::new(45_000_000);
			played.round_trip_ms = shortest;
			for _ in 0..4 {
				assert_eq!(played.second(0, 0), None);
			}
			played.round_trip_ms = 85;
			let change = asked_blind(&mut played);
			assert_eq!((change.bitrate_bps, change.parity_percent), (18_000_000, 20));
		}

		// A stray request on a clean link changes nothing, and nor does one
		// that comes with reports of what was lost.
		let mut played = Played::settled(45_000_000);
		played.follower.key_frame_asked();
		for _ in 0..8 {
			assert_eq!(played.second(0, 0), None);
		}
		for _ in 0..4 {
			played.follower.key_frame_asked();
			assert_eq!(played.second(30, 0), None);
		}
	}

	/// After a cut, a link that also loses packets at random gives up a
	/// frame now and then. The raise that follows is taken back once, and
	/// lost frames with no raise before them change nothing.
	#[test]
	fn a_lost_frame_after_a_cut_takes_back_one_raise_and_no_more() {
		let now = Instant::now();
		let mut played = Played {
			follower: LinkFollower::new(45_000_000, 20, false, now),
			now,
			round_trip_ms: 12,
		};
		for _ in 0..3 {
			assert_eq!(played.second(0, 0), None);
		}
		assert_eq!(played.second(530, 60).expect("a cut").bitrate_bps, 27_000_000);
		for _ in 0..5 {
			assert_eq!(played.second(30, 2), None, "no raise to take back");
		}
		// Clean seconds raise it, and the frame lost after that takes one
		// raise back and holds the bitrate there.
		for _ in 0..2 {
			assert_eq!(played.second(30, 0), None);
		}
		assert_eq!(played.second(30, 0).expect("a raise").bitrate_bps, 31_050_000);
		assert_eq!(played.second(30, 2).expect("a step back").bitrate_bps, 27_000_000);
		for _ in 0..10 {
			assert_eq!(played.second(30, 2), None);
		}
	}

	/// A key frame is what the link takes in 50 ms, between 20 and 150 kB,
	/// and its quantiser follows what the last one came out as.
	#[test]
	fn a_key_frame_is_coded_for_the_size_the_link_takes() {
		assert_eq!(KeyFrameQuantiser::target_bytes(45_000_000), 150_000);
		assert_eq!(KeyFrameQuantiser::target_bytes(16_000_000), 100_000);
		assert_eq!(KeyFrameQuantiser::target_bytes(1_000_000), 20_000);

		let mut key = KeyFrameQuantiser::default();
		assert_eq!(key.quantiser(150_000), 38);
		// Twice the size wanted: twelve steps coarser.
		key.learn(38, 300_000);
		assert_eq!(key.quantiser(150_000), 50);
		// The size wanted: the same again.
		key.learn(50, 150_000);
		assert_eq!(key.quantiser(150_000), 50);
		// The bitrate is cut and a sixth of that is wanted: as coarse as
		// there is. Raised again, back to where it was.
		assert_eq!(key.quantiser(25_000), 51);
		assert_eq!(key.quantiser(150_000), 50);
		// A quarter of the size wanted: finer, and no finer than a key
		// frame is coded.
		key.learn(50, 37_500);
		assert_eq!(key.quantiser(150_000), 26);
		key.learn(26, 37_500);
		assert_eq!(key.quantiser(150_000), 24);
	}

	/// A picture left coarse by motion is made finer once it has been still
	/// for three frames, a step at a time, each after the last has passed.
	#[test]
	fn a_still_picture_is_made_finer_a_step_at_a_time() {
		let mut still = StillPicture::default();
		let mut now = Instant::now();
		still.content(Some(30));
		assert_eq!(still.repeat(8_000_000, now), None);
		assert_eq!(still.repeat(8_000_000, now), None);
		assert_eq!(still.repeat(8_000_000, now), Some(26));
		// 100 kB at 8 Mbit/s is a tenth of a second.
		still.refined(26, 100_000, 8_000_000, now);
		now += Duration::from_millis(50);
		assert_eq!(still.repeat(8_000_000, now), None, "the last step is still on its way");
		now += Duration::from_millis(60);
		assert_eq!(still.repeat(8_000_000, now), Some(22));
		still.refined(22, 1_000, 8_000_000, now);
		now += Duration::from_millis(10);
		// A fast link takes larger steps, a slow one smaller, and it ends
		// at the still quantiser.
		assert_eq!(still.repeat(45_000_000, now), Some(16));
		assert_eq!(still.repeat(3_000_000, now), Some(20));
		still.refined(13, 1_000, 45_000_000, now);
		now += Duration::from_millis(10);
		assert_eq!(still.repeat(45_000_000, now), Some(12));
		still.refined(12, 1_000, 45_000_000, now);
		now += Duration::from_millis(10);
		assert_eq!(still.repeat(45_000_000, now), None);
		// New content starts it over.
		still.content(Some(34));
		assert_eq!(still.repeat(45_000_000, now), None);
	}

	/// A link that is full and loses packets as well: the parity given
	/// before the cut goes with it, and frames still lost after it are the
	/// link still full, answered with less bitrate and no parity.
	#[test]
	fn a_full_link_is_given_no_parity() {
		let mut played = Played::settled(45_000_000);
		assert_eq!(played.second(30, 2).expect("more parity").parity_percent, 35);
		let cut = played.second(530, 60).expect("a cut");
		assert_eq!((cut.bitrate_bps, cut.parity_percent), (27_000_000, 20));
		// Frames still lost, one in twelve of them.
		let cut = played.second(30, 5).expect("a cut");
		assert_eq!((cut.bitrate_bps, cut.parity_percent), (22_950_000, 20));
		// One frame in sixty is not that.
		assert_eq!(played.second(30, 1), None);
		// Key frames asked for blind are a cut too, and at once.
		played.round_trip_ms = 60;
		played.follower.key_frame_asked();
		assert_eq!(played.second(0, 0), None);
		played.follower.key_frame_asked();
		assert_eq!(played.second(0, 0), None);
		played.follower.key_frame_asked();
		let cut = played.second(0, 0).expect("a cut");
		assert_eq!((cut.bitrate_bps, cut.parity_percent), (9_180_000, 20));
	}

	#[test]
	fn the_bitrate_stops_at_the_floor() {
		let mut played = Played::settled(2_000_000);
		assert_eq!(played.second(500, 60).expect("a cut").bitrate_bps, 1_200_000);
		assert_eq!(played.second(500, 60).expect("a cut").bitrate_bps, 1_000_000);
		assert_eq!(played.second(500, 60), None);
	}

	#[test]
	fn reports_add_up_until_they_are_taken() {
		let reports = LossReports::default();
		// Rebuilt from parity: two packets lost, no frame.
		reports.report(2, true);
		// Given up on: five lost, and the frame with them.
		reports.report(5, false);
		reports.ping(40);
		assert_eq!(
			reports.take(),
			Heard {
				lost_packets: 7,
				lost_frames: 1,
				reports: 2,
				pings: 1,
				round_trip_ms: 40
			}
		);
		assert_eq!(
			reports.take(),
			Heard {
				round_trip_ms: 40,
				..Heard::default()
			}
		);
	}
}
