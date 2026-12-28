//! CP4 host model only. Audited transition-window closures on artificial data.
//! No real Audit client, updater, signatures, state storage or service startup.
//! CLOSED remains CLOSED even if the modeled closed-event ACK is accepted.
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex, MutexGuard, RwLock, RwLockReadGuard,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Closed,
    Ready,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Ticket {
    transaction: u64,
    epoch: u64,
    state_seq: u64,
    state_digest: [u8; 32],
    expected_event_digest: [u8; 32],
    previous_audit_floor: u64,
    event: Event,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Ack {
    ticket: Ticket,
    sequence: u64,
    // Independently observed in the fixture, not echoed from Ticket.
    observed_event_digest: [u8; 32],
    record_chain_digest: [u8; 32],
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Progress {
    BeforeClose,
    Awaiting(Ticket),
    EvidenceRecorded(Ack),
}
#[derive(Debug, Eq, PartialEq)]
enum Outcome {
    NeedsRecovery,
    EvidenceRecordedNotOpened,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refusal {
    Busy,
    Changed,
    InvalidTicket,
}

struct Scenario {
    serial: Mutex<()>,
    gate: RwLock<()>,
    legacy_ledger: Mutex<Progress>,
    closed: AtomicBool,
}

impl Scenario {
    fn new() -> Self {
        Self {
            serial: Mutex::new(()),
            gate: RwLock::new(()),
            legacy_ledger: Mutex::new(Progress::BeforeClose),
            closed: AtomicBool::new(false),
        }
    }

    fn coordinate(&self) -> Result<Coordinator<'_>, Refusal> {
        Ok(Coordinator {
            fixture: self,
            _owner: self.serial.try_lock().map_err(|_| Refusal::Busy)?,
        })
    }

    fn reader(&self) -> Option<RwLockReadGuard<'_, ()>> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let guard = self.gate.try_read().ok()?;
        if self.closed.load(Ordering::Acquire) {
            None
        } else {
            Some(guard)
        }
    }
}

struct Coordinator<'a> {
    fixture: &'a Scenario,
    _owner: MutexGuard<'a, ()>,
}

impl Coordinator<'_> {
    /// This slice begins after the earlier intent stage has been accepted.
    /// The atomic marker is only a stand-in for a durable CLOSED write.
    fn stage_closed_wait(&self, ticket: Ticket) -> Result<(), Refusal> {
        if ticket.event != Event::Closed
            || ticket.transaction == 0
            || ticket.epoch == 0
            || ticket.state_seq == 0
        {
            return Err(Refusal::InvalidTicket);
        }
        self.fixture.closed.store(true, Ordering::Release);
        let _short_gate = self.fixture.gate.try_write().map_err(|_| Refusal::Busy)?;
        let mut ledger = self
            .fixture
            .legacy_ledger
            .try_lock()
            .map_err(|_| Refusal::Busy)?;
        match *ledger {
            Progress::BeforeClose => {
                *ledger = Progress::Awaiting(ticket);
                Ok(())
            }
            // A reopened coordinator must reconcile rather than blindly
            // dispatching the old request again, even if the ticket matches.
            _ => Err(Refusal::Changed),
        }
    }

    fn close_and_observe(
        &self,
        ticket: Ticket,
        wait_for_ack: impl FnOnce(Ticket) -> Option<Ack>,
    ) -> Result<Outcome, Refusal> {
        self.stage_closed_wait(ticket)?;
        // No gate/ledger guard is returned by stage_closed_wait. Only the
        // transaction owner remains held across this external observation.
        self.reconcile(ticket, wait_for_ack(ticket))
    }

    fn reconcile(&self, ticket: Ticket, observed: Option<Ack>) -> Result<Outcome, Refusal> {
        let _short_gate = self.fixture.gate.try_write().map_err(|_| Refusal::Busy)?;
        let mut ledger = self
            .fixture
            .legacy_ledger
            .try_lock()
            .map_err(|_| Refusal::Busy)?;
        if *ledger != Progress::Awaiting(ticket) || !self.fixture.closed.load(Ordering::Acquire) {
            return Err(Refusal::Changed);
        }
        let Some(ack) = observed.filter(|a| {
            a.ticket == ticket
                && a.sequence > ticket.previous_audit_floor
                && a.observed_event_digest == ticket.expected_event_digest
        }) else {
            // No external response is not proof of no write. Preserve
            // the transaction and CLOSED; don't open and don't resend.
            return Ok(Outcome::NeedsRecovery);
        };
        *ledger = Progress::EvidenceRecorded(ack);
        Ok(Outcome::EvidenceRecordedNotOpened)
    }
}

fn ticket() -> Ticket {
    Ticket {
        transaction: 7,
        epoch: 2,
        state_seq: 31,
        state_digest: [4; 32],
        expected_event_digest: [7; 32],
        previous_audit_floor: 122,
        event: Event::Closed,
    }
}
fn ack(ticket: Ticket) -> Ack {
    Ack {
        ticket,
        sequence: 123,
        observed_event_digest: [7; 32],
        record_chain_digest: [6; 32],
    }
}

#[test]
fn ack_wait_holds_transaction_owner_but_neither_short_lock() {
    let c = Scenario::new();
    let tx = c.coordinate().unwrap();
    let t = ticket();
    let result = tx.close_and_observe(t, |observed| {
        assert_eq!(observed, t);
        std::thread::scope(|threads| {
            threads
                .spawn(|| {
                    assert!(c.coordinate().is_err());
                    assert!(c.gate.try_write().is_ok());
                    assert_eq!(*c.legacy_ledger.try_lock().unwrap(), Progress::Awaiting(t));
                    assert!(c.reader().is_none());
                })
                .join()
                .unwrap();
        });
        Some(ack(t))
    });
    assert_eq!(result, Ok(Outcome::EvidenceRecordedNotOpened));
    assert_eq!(
        *c.legacy_ledger.lock().unwrap(),
        Progress::EvidenceRecorded(ack(t))
    );
    assert!(c.reader().is_none());
}

#[test]
fn close_precedes_draining_existing_reader_but_never_waits_under_legacy_lock() {
    let c = Scenario::new();
    let previously_admitted = c.reader().unwrap();
    let tx = c.coordinate().unwrap();
    let t = ticket();
    assert_eq!(
        tx.close_and_observe(t, |_| panic!("no dispatch before drain")),
        Err(Refusal::Busy)
    );
    assert!(c.reader().is_none());
    assert_eq!(*c.legacy_ledger.try_lock().unwrap(), Progress::BeforeClose);
    drop(previously_admitted);
    assert_eq!(
        tx.close_and_observe(t, |_| Some(ack(t))),
        Ok(Outcome::EvidenceRecordedNotOpened)
    );
}

#[test]
fn absence_of_ack_never_reissues_and_recovery_can_match_a_separate_observation() {
    let c = Scenario::new();
    let t = ticket();
    assert_eq!(
        c.coordinate().unwrap().close_and_observe(t, |_| None),
        Ok(Outcome::NeedsRecovery)
    );
    assert_eq!(*c.legacy_ledger.lock().unwrap(), Progress::Awaiting(t));
    assert!(c.reader().is_none());
    let recovery = c.coordinate().unwrap();
    assert_eq!(
        recovery.close_and_observe(t, |_| panic!("must not resend")),
        Err(Refusal::Changed)
    );
    assert_eq!(
        recovery.reconcile(t, Some(ack(t))),
        Ok(Outcome::EvidenceRecordedNotOpened)
    );
    assert_eq!(recovery.reconcile(t, Some(ack(t))), Err(Refusal::Changed));
    assert!(c.reader().is_none());
}

#[test]
fn acknowledgments_from_other_contexts_leave_original_checkpoint_closed() {
    let c = Scenario::new();
    let tx = c.coordinate().unwrap();
    let t = ticket();
    let alternatives = [
        Ack {
            ticket: Ticket {
                transaction: 8,
                ..t
            },
            ..ack(t)
        },
        Ack {
            ticket: Ticket { epoch: 3, ..t },
            ..ack(t)
        },
        Ack {
            ticket: Ticket { state_seq: 32, ..t },
            ..ack(t)
        },
        Ack {
            ticket: Ticket {
                state_digest: [5; 32],
                ..t
            },
            ..ack(t)
        },
        Ack {
            ticket: Ticket {
                event: Event::Ready,
                ..t
            },
            ..ack(t)
        },
        Ack {
            sequence: t.previous_audit_floor,
            ..ack(t)
        },
    ];
    tx.stage_closed_wait(t).unwrap();
    for wrong in alternatives {
        assert_eq!(tx.reconcile(t, Some(wrong)), Ok(Outcome::NeedsRecovery));
        assert_eq!(*c.legacy_ledger.lock().unwrap(), Progress::Awaiting(t));
        assert!(c.reader().is_none());
    }
}

#[test]
fn matching_ticket_and_position_do_not_substitute_for_observed_event() {
    let c = Scenario::new();
    let tx = c.coordinate().unwrap();
    let t = ticket();
    let correct = ack(t);
    tx.stage_closed_wait(t).unwrap();

    // Same echoed ticket, position, and chain digest. The independent
    // observer found other event bytes; neither outer value supplies them.
    let wrong = Ack {
        observed_event_digest: correct.record_chain_digest,
        ..correct
    };
    assert_eq!(tx.reconcile(t, Some(wrong)), Ok(Outcome::NeedsRecovery));
    assert_eq!(*c.legacy_ledger.lock().unwrap(), Progress::Awaiting(t));
    assert!(c.reader().is_none());

    assert_eq!(
        tx.reconcile(t, Some(correct)),
        Ok(Outcome::EvidenceRecordedNotOpened)
    );
    assert_eq!(
        *c.legacy_ledger.lock().unwrap(),
        Progress::EvidenceRecorded(correct)
    );
    assert!(c.reader().is_none());
}

#[test]
fn another_owned_transaction_cannot_relabel_pending_state() {
    let c = Scenario::new();
    let first = ticket();
    let second = Ticket {
        transaction: 9,
        ..first
    };
    c.coordinate().unwrap().stage_closed_wait(first).unwrap();
    let restarted = c.coordinate().unwrap();
    assert_eq!(
        restarted.close_and_observe(second, |_| panic!("wrong transaction")),
        Err(Refusal::Changed)
    );
    assert_eq!(
        restarted.reconcile(second, Some(ack(second))),
        Err(Refusal::Changed)
    );
    assert_eq!(*c.legacy_ledger.lock().unwrap(), Progress::Awaiting(first));
}
