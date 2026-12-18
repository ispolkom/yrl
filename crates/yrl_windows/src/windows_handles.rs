use std::collections::{HashMap, HashSet};
#[path = "download_slots.rs"]
pub(crate) mod download_slots;
use download_slots::DownloadSlots;

const MAX_TERMINALS: usize = 8;
const MAX_DIRECTORY_READS: usize = 2;

// One lock makes admitting a terminal and detaching its session mutually exclusive.
// No native I/O is done while the lock is held.
pub(crate) struct Handles<S, T, D = ()> {
    pub(crate) sessions: HashMap<u64, S>,
    pub(crate) terminals: HashMap<u64, (u64, T)>,
    directory_reads: HashSet<u64>,
    pub(crate) downloads: DownloadSlots<D>,
}
impl<S, T, D> Handles<S, T, D> {
    pub(crate) fn new() -> Self {
        Self { sessions: HashMap::new(), terminals: HashMap::new(), directory_reads: HashSet::new(), downloads: DownloadSlots::new() }
    }
    pub(crate) fn admit_terminal(&mut self, id: u64, owner: u64, terminal: T) -> Result<(), T> {
        if !self.sessions.contains_key(&owner) || self.terminals.len() >= MAX_TERMINALS {
            return Err(terminal);
        }
        self.terminals.insert(id, (owner, terminal));
        Ok(())
    }
    pub(crate) fn begin_directory_read(&mut self, owner: u64) -> bool {
        self.sessions.contains_key(&owner)
            && self.directory_reads.len() < MAX_DIRECTORY_READS
            && self.directory_reads.insert(owner)
    }
    pub(crate) fn end_directory_read(&mut self, owner: u64) {
        self.directory_reads.remove(&owner);
    }
    pub(crate) fn detach(&mut self, owner: u64) -> Option<S> {
        let session = self.sessions.remove(&owner);
        self.terminals.retain(|_, (session_id, _)| *session_id != owner);
        session
    }
}

#[cfg(test)]
mod handle_tests {
    use super::{Handles, MAX_TERMINALS};

    #[test]
    fn listing_slots_are_bounded_and_stay_reserved_until_work_ends() {
        let mut h: Handles<_, ()> = Handles::new();
        h.sessions.insert(1, "a");
        h.sessions.insert(2, "b");
        h.sessions.insert(3, "c");
        assert!(!h.begin_directory_read(9));
        assert!(h.begin_directory_read(1));
        assert!(!h.begin_directory_read(1));
        assert!(h.begin_directory_read(2));
        assert!(!h.begin_directory_read(3));
        assert_eq!(h.detach(1), Some("a"));
        assert!(!h.begin_directory_read(3));
        h.end_directory_read(1);
        assert!(h.begin_directory_read(3));
        assert!(!h.begin_directory_read(1));
        h.end_directory_read(2);
        assert!(h.begin_directory_read(2));
    }

    #[test]
    fn detach_removes_only_terminals_owned_by_that_session() {
        let mut h = Handles::<_, _>::new();
        h.sessions.insert(1, "a");
        h.sessions.insert(2, "b");
        assert_eq!(h.admit_terminal(3, 1, "pty-a"), Ok(()));
        assert_eq!(h.admit_terminal(4, 2, "pty-b"), Ok(()));
        assert_eq!(h.detach(1), Some("a"));
        assert!(!h.terminals.contains_key(&3));
        assert_eq!(h.terminals.get(&4), Some(&(2, "pty-b")));
        assert_eq!(h.detach(1), None);
    }

    #[test]
    fn completed_open_cannot_leave_a_handle_after_disconnect() {
        let mut h = Handles::<_, _>::new();
        h.sessions.insert(1, "client");
        let pending = h.sessions.get(&1).copied().unwrap();
        assert_eq!(h.detach(1), Some(pending));
        assert_eq!(h.admit_terminal(2, 1, "close-me"), Err("close-me"));
        assert!(h.terminals.is_empty());
    }

    #[test]
    fn capacity_returns_unregistered_terminal_for_close_and_reopens_after_detach() {
        let mut h = Handles::<_, _>::new();
        h.sessions.insert(1, "a");
        h.sessions.insert(2, "b");
        for id in 10..10 + MAX_TERMINALS as u64 {
            assert_eq!(h.admit_terminal(id, 1, "owned"), Ok(()));
        }
        assert_eq!(h.admit_terminal(2, 2, "close-me"), Err("close-me"));
        assert_eq!(h.detach(1), Some("a"));
        assert_eq!(h.admit_terminal(2, 2, "owned"), Ok(()));
    }
}
