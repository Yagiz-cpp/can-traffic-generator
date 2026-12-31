//! Sends the messages of the catalogue periodically, each like one ECU.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::signal::{SigSet, Signal};
use socketcan::{CanFrame, CanSocket, EmbeddedFrame, Socket, StandardId};

use crate::attack::{Attack, Kind};
use crate::catalog::Message;
use crate::log::{Entry, Log};
use crate::profile::{Byte, Profile};
use crate::random::Random;
use crate::schedule::Schedule;

/// If the queue of the interface is full, how often and when to try again?
const ATTEMPTS: u32 = 5;
const RETRY_DELAY: Duration = Duration::from_micros(100);

/// What all threads use together.
struct Shared {
    socket: CanSocket,
    log: Log,
    start: Instant,
    sent: AtomicU64,
    dropped: AtomicU64,
}

/// One message, with everything its thread needs to send it.
struct Ecu {
    message: Message,
    schedule: Schedule,
    data: Random,
    /// Which data bytes are fixed and which are random (all random by default).
    template: [Byte; 8],
    /// If set, a masquerade silences this ECU between these two times.
    silent: Option<(Duration, Duration)>,
}

/// Sends all messages at the same time, each from its own thread. Runs until
/// Ctrl-C, which is a normal end, or until the first error in any thread.
pub fn send_all(
    socket: CanSocket,
    log: Log,
    messages: Vec<Message>,
    seed: u64,
    profile: &Profile,
    attack: Option<Attack>,
) -> Result<(), String> {
    // Before starting threads: they inherit that these signals do not kill us.
    let signals = block_stop_signals().map_err(|e| format!("signals: {e}"))?;

    // Masquerade and suspension both silence the ECU that owns the target ID.
    // A masquerade also copies its period and length to take its place.
    let mut silence = None;
    let mut masq_target = None;
    if let Some(attack) = &attack {
        let target = match attack.kind {
            Kind::Masquerade { id, .. } | Kind::Suspend { id } => Some(id),
            _ => None,
        };
        if let Some(id) = target {
            let message = messages.iter().find(|m| m.id == id).ok_or_else(|| {
                format!(
                    "{} id {id:#05x} is not in the catalogue",
                    attack.class().to_lowercase()
                )
            })?;
            silence = Some((id, attack.start, attack.start + attack.duration));
            if matches!(attack.kind, Kind::Masquerade { .. }) {
                masq_target = Some((message.period, message.len));
            }
        }
    }

    let shared = Arc::new(Shared {
        socket,
        log,
        start: Instant::now(),
        sent: AtomicU64::new(0),
        dropped: AtomicU64::new(0),
    });
    // The first result that arrives here ends the program.
    let (results, first_result) = mpsc::channel();
    let mut threads = Vec::new();
    let mut stoppers = Vec::new();

    let mut seeds = Random::new(seed);
    for ecu in create_ecus(messages, &mut seeds, silence, profile) {
        let shared = Arc::clone(&shared);
        let results = results.clone();
        let (stopper, stopped) = mpsc::channel();
        stoppers.push(stopper);
        threads.push(thread::spawn(move || {
            if let Err(error) = run_ecu(&shared, ecu, &stopped) {
                let _ = results.send(Err(error));
            }
        }));
    }
    if let Some(attack) = attack {
        let shared = Arc::clone(&shared);
        let results = results.clone();
        let seed = seeds.next();
        let (stopper, stopped) = mpsc::channel();
        stoppers.push(stopper);
        threads.push(thread::spawn(move || {
            if let Err(error) = run_attack(&shared, &attack, seed, masq_target, &stopped) {
                let _ = results.send(Err(error));
            }
        }));
    }
    thread::spawn(move || {
        if signals.wait().is_ok() {
            let _ = results.send(Ok(()));
        }
    });

    let result = first_result.recv().unwrap_or(Ok(()));

    // Wakes up all ECUs. Each one still logs the frame it has just sent.
    drop(stoppers);
    for thread in threads {
        let _ = thread.join();
    }
    println!(
        "Stopped: {} frames sent, {} dropped because the queue was full",
        shared.sent.load(Ordering::Relaxed),
        shared.dropped.load(Ordering::Relaxed)
    );
    result
}

/// Ctrl-C (SIGINT) and `kill` (SIGTERM) now wait until we ask for them.
fn block_stop_signals() -> nix::Result<SigSet> {
    let mut signals = SigSet::empty();
    signals.add(Signal::SIGINT);
    signals.add(Signal::SIGTERM);
    signals.thread_block()?;
    Ok(signals)
}

/// Each ECU gets seeds of its own: otherwise, messages with the same period
/// would always be sent together, with the same data.
fn create_ecus(
    messages: Vec<Message>,
    seeds: &mut Random,
    silence: Option<(u32, Duration, Duration)>,
    profile: &Profile,
) -> Vec<Ecu> {
    messages
        .into_iter()
        .map(|message| Ecu {
            schedule: Schedule::new(message.period, seeds.next()),
            data: Random::new(seeds.next()),
            template: profile.template(message.id),
            // Only the targeted ECU is silenced, and only in the attack window.
            silent: silence.and_then(|(id, start, end)| (id == message.id).then_some((start, end))),
            message,
        })
        .collect()
}

/// Whether a wait ended normally or because the stop channel was closed.
enum Woke {
    Timeout,
    Stopped,
}

/// Sleeps until `target` after `start`. Ends early, returning Stopped, when the
/// other end of `stopped` is dropped; nothing is ever sent through `stopped`.
fn sleep_until(start: Instant, target: Duration, stopped: &Receiver<()>) -> Woke {
    let wait = target.saturating_sub(start.elapsed());
    match stopped.recv_timeout(wait) {
        Err(RecvTimeoutError::Timeout) => Woke::Timeout,
        _ => Woke::Stopped,
    }
}

/// Sends one message until an error occurs or the other end of `stopped` is gone.
fn run_ecu(shared: &Shared, mut ecu: Ecu, stopped: &Receiver<()>) -> Result<(), String> {
    let Message { id, len, .. } = ecu.message;

    for time in ecu.schedule {
        let data = fill_data(&ecu.template, &mut ecu.data, len);
        let frame = build_frame(id, len, &data).ok_or("impossible ID or length")?;

        // Wait for a point in time, not for a period: being late once does not
        // delay all later frames.
        if let Woke::Stopped = sleep_until(shared.start, time, stopped) {
            return Ok(());
        }

        // A masquerade silences this ECU for a while: it stays quiet so the
        // attacker can send the same ID in its place.
        if let Some((start, end)) = ecu.silent
            && (start..end).contains(&time)
        {
            continue;
        }

        let ready = shared.start.elapsed();
        if !send_frame(&shared.socket, &frame)? {
            shared.dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let sent = shared.start.elapsed();
        shared.sent.fetch_add(1, Ordering::Relaxed);

        // After sending, so that the log never contains a frame that failed.
        shared
            .log
            .write(&Entry {
                sent,
                ready,
                id,
                len,
                data,
                attack: None,
            })
            .map_err(|e| format!("cannot write the log: {e}"))?;
    }
    Ok(())
}

/// Sends the attack's frames during its time window. The normal traffic goes on
/// the whole time; each attack frame is logged with its class and the attacker
/// as its source.
fn run_attack(
    shared: &Shared,
    attack: &Attack,
    seed: u64,
    masq_target: Option<(Duration, u8)>,
    stopped: &Receiver<()>,
) -> Result<(), String> {
    // Suspension sends nothing: the target ECU is silenced by its own time
    // window (set in create_ecus), so the attacker thread has no work to do.
    if let Kind::Suspend { .. } = attack.kind {
        return Ok(());
    }

    let class = attack.class();
    let mut random = Random::new(seed);
    // With no rate, a masquerade sends at the silenced ECU's own period.
    let interval = match (attack.rate_hz, masq_target) {
        (rate, _) if rate > 0.0 => Duration::from_secs_f64(1.0 / rate),
        (_, Some((period, _))) => period,
        (_, None) => return Err("attack has no rate".to_string()),
    };
    // A masquerade without a fixed payload copies the ECU's frame length.
    let masq_len = masq_target.map(|(_, len)| len).unwrap_or(0);
    let end = attack.start + attack.duration;
    let mut target = attack.start;

    while shared.start.elapsed() < end {
        if let Woke::Stopped = sleep_until(shared.start, target, stopped) {
            return Ok(());
        }
        if shared.start.elapsed() >= end {
            break;
        }
        let (id, len, data) = attack_payload(&attack.kind, masq_len, &mut random);
        let frame = build_frame(id, len, &data).ok_or("cannot build the attack frame")?;
        let ready = shared.start.elapsed();
        if send_frame(&shared.socket, &frame)? {
            let sent = shared.start.elapsed();
            shared.sent.fetch_add(1, Ordering::Relaxed);
            shared
                .log
                .write(&Entry {
                    sent,
                    ready,
                    id,
                    len,
                    data,
                    attack: Some(class),
                })
                .map_err(|e| format!("cannot write the log: {e}"))?;
        } else {
            shared.dropped.fetch_add(1, Ordering::Relaxed);
        }
        target += interval;
    }
    Ok(())
}

/// The ID, length and data of the next attack frame. `masq_len` is the length a
/// masquerade uses when it has no fixed payload; it is ignored by the others.
fn attack_payload(kind: &Kind, masq_len: u8, random: &mut Random) -> (u32, u8, [u8; 8]) {
    match *kind {
        // DoS: always the highest priority, with no data.
        Kind::Dos => (0x000, 0, [0; 8]),
        // Fuzzing: a random standard ID, a random (or fixed) length, random data.
        Kind::Fuzz { dlc } => {
            let id = random.below(0x800) as u32;
            let len = dlc.unwrap_or_else(|| random.below(9) as u8);
            (id, len, random_data(random, len))
        }
        // Spoofing: a real ID, with a fixed payload or, without one, random data.
        Kind::Spoof { id, len, data } => {
            (id, len, data.unwrap_or_else(|| random_data(random, len)))
        }
        // Masquerade: a fixed payload, or random data as long as the ECU's own.
        Kind::Masquerade {
            id,
            data: Some((len, bytes)),
        } => (id, len, bytes),
        Kind::Masquerade { id, data: None } => (id, masq_len, random_data(random, masq_len)),
        // Suspension sends no frames, so run_attack returns before reaching here.
        Kind::Suspend { .. } => unreachable!("suspension sends no frames"),
    }
}

/// Returns false if the queue of the interface stays full. On a busy bus this is
/// normal, so it is not an error.
fn send_frame(socket: &CanSocket, frame: &CanFrame) -> Result<bool, String> {
    for _ in 0..ATTEMPTS {
        match socket.write_frame(frame) {
            Ok(()) => return Ok(true),
            Err(e) if e.raw_os_error() == Some(Errno::ENOBUFS as i32) => {
                thread::sleep(RETRY_DELAY);
            }
            Err(e) => return Err(format!("cannot send: {e}")),
        }
    }
    Ok(false)
}

/// Random values in the first `len` bytes, 0 in the others. Used by the attacker,
/// which does not follow a payload profile.
fn random_data(random: &mut Random, len: u8) -> [u8; 8] {
    let mut data = [0; 8];
    for byte in data.iter_mut().take(len.into()) {
        *byte = random.below(256) as u8;
    }
    data
}

/// One frame's data from a payload template: a fixed byte stays, a random byte is
/// re-rolled. Only the first `len` bytes are used; the rest stay 0. With an
/// all-random template this draws exactly like `random_data`.
fn fill_data(template: &[Byte; 8], random: &mut Random, len: u8) -> [u8; 8] {
    let mut data = [0; 8];
    for (byte, slot) in data.iter_mut().zip(template).take(len.into()) {
        *byte = match *slot {
            Byte::Fixed(value) => value,
            Byte::Random => random.below(256) as u8,
        };
    }
    data
}

/// None if the ID or the length is not possible in classical CAN.
fn build_frame(id: u32, len: u8, data: &[u8; 8]) -> Option<CanFrame> {
    let id = StandardId::new(id.try_into().ok()?)?;
    CanFrame::new(id, data.get(..len.into())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn two_ecus(seed: u64) -> Vec<Ecu> {
        let message = |id| Message {
            id,
            period: Duration::from_millis(10),
            len: 8,
        };
        create_ecus(
            vec![message(0x100), message(0x200)],
            &mut Random::new(seed),
            None,
            &Profile::default(),
        )
    }

    #[test]
    fn a_masquerade_silences_only_its_target() {
        let message = |id| Message {
            id,
            period: Duration::from_millis(10),
            len: 8,
        };
        let window = (Duration::from_secs(1), Duration::from_secs(2));
        let ecus = create_ecus(
            vec![message(0x100), message(0x200)],
            &mut Random::new(1),
            Some((0x100, window.0, window.1)),
            &Profile::default(),
        );
        assert_eq!(ecus[0].silent, Some(window));
        assert_eq!(ecus[1].silent, None);
    }

    #[test]
    fn fill_data_keeps_fixed_bytes_and_rolls_random_ones() {
        let template = [
            Byte::Fixed(0xAB),
            Byte::Random,
            Byte::Fixed(0),
            Byte::Random,
            Byte::Random,
            Byte::Random,
            Byte::Random,
            Byte::Fixed(0xCD),
        ];
        let mut random = Random::new(1);
        let a = fill_data(&template, &mut random, 8);
        let b = fill_data(&template, &mut random, 8);
        // fixed bytes are the same every frame; at least one random byte differs
        assert_eq!((a[0], a[2], a[7]), (0xAB, 0, 0xCD));
        assert_eq!((a[0], a[2], a[7]), (b[0], b[2], b[7]));
        assert_ne!(a, b);
        // an all-random template draws exactly like random_data (reproducible)
        let all_random = [Byte::Random; 8];
        assert_eq!(
            fill_data(&all_random, &mut Random::new(7), 5),
            random_data(&mut Random::new(7), 5)
        );
        // bytes past len stay 0
        assert_eq!(fill_data(&template, &mut Random::new(1), 1)[1..], [0; 7]);
    }

    #[test]
    fn ecus_with_the_same_period_differ_in_time_and_data() {
        let [a, b] = &mut two_ecus(1)[..] else {
            panic!("two ECUs expected");
        };
        assert_ne!(a.schedule.next(), b.schedule.next());
        assert_ne!(random_data(&mut a.data, 8), random_data(&mut b.data, 8));
    }

    #[test]
    fn data_is_repeatable_by_seed() {
        let first_data = |seed| random_data(&mut two_ecus(seed)[0].data, 8);
        assert_eq!(first_data(7), first_data(7));
        assert_ne!(first_data(7), first_data(8));
    }

    #[test]
    fn only_the_first_bytes_are_random() {
        let mut random = Random::new(1);
        let all: Vec<_> = (0..100).map(|_| random_data(&mut random, 3)).collect();
        for i in 0..8 {
            assert_eq!(all.iter().any(|data| data[i] != 0), i < 3, "byte {i}");
        }
    }

    #[test]
    fn dos_payload_is_fixed_and_fuzz_payload_is_repeatable() {
        assert_eq!(
            attack_payload(&Kind::Dos, 0, &mut Random::new(1)),
            (0, 0, [0; 8])
        );
        let fuzz = |seed| attack_payload(&Kind::Fuzz { dlc: None }, 0, &mut Random::new(seed));
        let (id, len, _) = fuzz(1);
        assert!(id <= 0x7FF && len <= 8);
        assert_eq!(fuzz(1), fuzz(1));
        assert_ne!(fuzz(1), fuzz(2));
        let (_, len, _) = attack_payload(&Kind::Fuzz { dlc: Some(3) }, 0, &mut Random::new(9));
        assert_eq!(len, 3);
    }

    #[test]
    fn masquerade_uses_the_ecu_length_unless_its_data_is_fixed() {
        // Without a payload, the data is random and as long as the ECU's frames.
        let (id, len, data) = attack_payload(
            &Kind::Masquerade {
                id: 0x100,
                data: None,
            },
            6,
            &mut Random::new(1),
        );
        assert_eq!((id, len), (0x100, 6));
        assert!(data[..6].iter().any(|&b| b != 0) && data[6..] == [0, 0]);
        // A fixed payload is sent exactly, with its own length.
        assert_eq!(
            attack_payload(
                &Kind::Masquerade {
                    id: 0x200,
                    data: Some((2, [0xAB, 0xCD, 0, 0, 0, 0, 0, 0])),
                },
                6,
                &mut Random::new(1),
            ),
            (0x200, 2, [0xAB, 0xCD, 0, 0, 0, 0, 0, 0])
        );
    }

    #[test]
    fn spoof_keeps_the_id_and_can_fix_or_randomise_the_data() {
        // A fixed payload is sent exactly, every time.
        let fixed = Kind::Spoof {
            id: 0x100,
            len: 2,
            data: Some([0xAB, 0xCD, 0, 0, 0, 0, 0, 0]),
        };
        assert_eq!(
            attack_payload(&fixed, 0, &mut Random::new(1)),
            (0x100, 2, [0xAB, 0xCD, 0, 0, 0, 0, 0, 0])
        );
        // Without a payload the ID stays, but the data is random and seeded.
        let random = || {
            attack_payload(
                &Kind::Spoof {
                    id: 0x100,
                    len: 4,
                    data: None,
                },
                0,
                &mut Random::new(1),
            )
        };
        let (id, len, data) = random();
        assert_eq!((id, len), (0x100, 4));
        assert_eq!(random(), (id, len, data));
        assert_ne!(data, [0; 8]);
    }

    #[test]
    fn frame_has_the_id_and_the_first_bytes() {
        let frame = build_frame(0x7FF, 3, &[1, 2, 3, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(frame.id(), StandardId::new(0x7FF).unwrap().into());
        assert_eq!(frame.data(), [1, 2, 3]);
    }

    #[test]
    fn impossible_frames_are_refused() {
        assert!(build_frame(0x800, 8, &[0; 8]).is_none());
        assert!(build_frame(0x10100, 8, &[0; 8]).is_none());
        assert!(build_frame(0x100, 9, &[0; 8]).is_none());
    }
}
