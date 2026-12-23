//! Getting the VPN back without the user: after the service dies, after the
//! machine sleeps and when the network changes.
//!
//! The rules live here, away from what they act on; [`crate::session`] acts.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use linmin_ipc::{Fault, FaultCode};

use crate::probe;

/// A new address has to stay this long: Wi-Fi comes and goes while it settles.
const SETTLE: Duration = Duration::from_secs(3);
/// Connections do not outlive a sleep or an outage of this length.
const NAP: Duration = Duration::from_secs(10);
const OUTAGE: Duration = Duration::from_secs(30);
/// How long each attempt waits, in seconds. The last one repeats.
const DELAYS: [u64; 5] = [2, 5, 15, 30, 60];
/// In a row, with a network. After that it is not a passing problem.
const MAX_ATTEMPTS: usize = 10;
/// A session that lasts this long starts the count again.
const STABLE: Duration = Duration::from_secs(120);

/// Any address on the Internet: only the way there matters, nothing is sent.
const OUTSIDE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

/// Notices when the connections of this machine cannot have survived.
#[derive(Default)]
pub struct Watch {
    asleep: Duration,
    /// The address packets to the Internet leave from now, and since when.
    now: Option<(Option<Ipv4Addr>, Instant)>,
    /// The last one that stayed.
    settled: Option<Ipv4Addr>,
    dead: bool,
}

impl Watch {
    /// True once each time everything has to connect again, as soon as there is a
    /// network to do it on.
    pub fn look(&mut self) -> bool {
        self.see(Instant::now(), time_asleep(), probe::source_towards(OUTSIDE))
    }

    fn see(&mut self, at: Instant, asleep: Duration, source: Option<Ipv4Addr>) -> bool {
        let (before, mut since) = *self.now.get_or_insert_with(|| {
            self.asleep = asleep;
            (source, at)
        });
        let slept = asleep.saturating_sub(self.asleep) >= NAP;
        self.asleep = asleep;
        if slept || source != before {
            // What there was may be gone in a moment: look again from here on.
            since = at;
        }
        self.now = Some((source, since));
        self.dead |= slept;
        let held = at.duration_since(since);
        let Some(address) = source else {
            self.dead |= held >= OUTAGE;
            return false;
        };
        if held < SETTLE {
            return false;
        }
        self.dead |= self.settled.replace(address).is_some_and(|last| last != address);
        std::mem::take(&mut self.dead)
    }

    pub fn online(&self) -> bool {
        self.now.is_some_and(|(source, _)| source.is_some())
    }
}

/// How long the machine has slept since it started.
fn time_asleep() -> Duration {
    let read = |clock| {
        // SAFETY: a timespec for the kernel to fill in.
        unsafe {
            let mut t: libc::timespec = std::mem::zeroed();
            libc::clock_gettime(clock, &mut t);
            Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
        }
    };
    // In this order, or time passing between the two would count as sleep.
    let awake = read(libc::CLOCK_MONOTONIC);
    read(libc::CLOCK_BOOTTIME).saturating_sub(awake)
}

/// From when the VPN is on until the user turns it off: keeps it that way.
#[derive(Default)]
pub struct Keeper {
    /// When the session that runs now came up.
    up: Option<Instant>,
    failures: usize,
    /// When to start the next session, while none runs.
    next: Option<Instant>,
}

impl Keeper {
    pub fn is_up(&mut self, at: Instant) {
        if at.duration_since(*self.up.get_or_insert(at)) >= STABLE {
            self.failures = 0;
        }
    }

    /// Whether to go on after `fault`.
    pub fn failed(&mut self, at: Instant, fault: &Fault) -> bool {
        self.up = None;
        if !passes(fault.code) || self.failures == MAX_ATTEMPTS {
            return false;
        }
        self.next = Some(at + Duration::from_secs(DELAYS[self.failures.min(DELAYS.len() - 1)]));
        self.failures += 1;
        true
    }

    pub fn again_now(&mut self, at: Instant) {
        self.up = None;
        self.next = Some(at);
    }

    /// Between two sessions.
    pub fn waiting(&self) -> bool {
        self.next.is_some()
    }

    /// Not up at the moment, but it was and will be.
    pub fn reviving(&self) -> bool {
        self.up.is_none()
    }

    /// True once, when it is time for the next session.
    pub fn due(&mut self, at: Instant) -> bool {
        self.next.take_if(|next| *next <= at).is_some()
    }
}

/// Whether trying again may help. Otherwise the user has to do something.
fn passes(code: FaultCode) -> bool {
    !matches!(
        code,
        FaultCode::NotAuthorized
            | FaultCode::RuntimeMissing
            | FaultCode::RuntimeCorrupt
            | FaultCode::InstallFailed
            | FaultCode::PrefixFailed
            | FaultCode::UnsupportedVersion
            | FaultCode::InterfaceBusy
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: Option<Ipv4Addr> = Some(Ipv4Addr::new(192, 168, 0, 2));
    const PHONE: Option<Ipv4Addr> = Some(Ipv4Addr::new(192, 168, 43, 7));

    /// Looks every second from `from` to `to` and tells when it fired.
    fn watch(w: &mut Watch, start: Instant, from: u64, to: u64, asleep: u64, source: Option<Ipv4Addr>) -> Vec<u64> {
        let see = |t: &u64| w.see(start + Duration::from_secs(*t), Duration::from_secs(asleep), source);
        (from..to).filter(see).collect()
    }

    #[test]
    fn a_steady_network_and_a_short_drop_are_left_alone() {
        let (mut w, t) = (Watch::default(), Instant::now());
        assert!(watch(&mut w, t, 0, 100, 500, HOME).is_empty());
        assert!(watch(&mut w, t, 100, 110, 500, None).is_empty());
        assert!(!w.online());
        assert!(watch(&mut w, t, 110, 200, 500, HOME).is_empty());
        // Nor a moment on another network.
        assert!(watch(&mut w, t, 200, 202, 500, PHONE).is_empty());
        assert!(watch(&mut w, t, 202, 300, 500, HOME).is_empty());
    }

    #[test]
    fn sleep_outage_and_another_network_fire_once_when_it_settles() {
        let (mut w, t) = (Watch::default(), Instant::now());
        assert!(watch(&mut w, t, 0, 100, 0, HOME).is_empty());
        assert_eq!(watch(&mut w, t, 100, 200, 0, PHONE), [103]);
        assert!(watch(&mut w, t, 200, 240, 0, None).is_empty());
        assert_eq!(watch(&mut w, t, 240, 300, 0, PHONE), [243]);
        // Awake again, with the old address still there for a moment.
        assert!(watch(&mut w, t, 300, 301, 3600, PHONE).is_empty());
        assert!(watch(&mut w, t, 301, 306, 3600, None).is_empty());
        assert_eq!(watch(&mut w, t, 306, 400, 3600, PHONE), [309]);
    }

    #[test]
    fn attempts_space_out_end_and_start_over_after_a_good_session() {
        let (mut k, t) = (Keeper::default(), Instant::now());
        let died = Fault::new(FaultCode::ServiceExited, "");
        k.is_up(t);
        assert!(!k.reviving() && !k.waiting());
        assert!(k.failed(t, &died) && k.waiting() && k.reviving());
        assert!(!k.due(t + Duration::from_secs(1)));
        assert!(k.due(t + Duration::from_secs(2)) && !k.waiting() && k.reviving());
        for _ in 1..MAX_ATTEMPTS {
            assert!(k.failed(t, &died));
        }
        assert!(!k.failed(t, &died));
        k.is_up(t);
        k.is_up(t + STABLE);
        assert!(k.failed(t, &died));
        assert!(!k.failed(t, &Fault::new(FaultCode::NotAuthorized, "")));
    }
}
