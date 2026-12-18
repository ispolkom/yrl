#[path = "download_lifecycle.rs"]
mod download_lifecycle;

use download_lifecycle::DownloadLifecycle;
use std::{collections::HashMap, sync::{Arc, atomic::{AtomicI32, Ordering}}};

const MAX_ACTIVE: usize = 2;

pub(crate) struct DownloadJob<C> {
    pub(crate) lifecycle: DownloadLifecycle,
    pub(crate) control: C,
    result: AtomicI32,
}
impl<C> DownloadJob<C> {
    pub(crate) fn result(&self) -> Option<i32> {
        let n = self.result.load(Ordering::Acquire);
        (n != i32::MIN).then_some(n)
    }
    pub(crate) fn finish(&self, n: i32) { self.result.store(n, Ordering::Release); }
}

struct JobEntry<C> {
    id: u64,
    job: Arc<DownloadJob<C>>,
}

pub(crate) struct DownloadSlots<C> {
    entries: HashMap<u64, JobEntry<C>>,
}

impl<C> DownloadSlots<C> {
    pub(crate) fn new() -> Self {
        Self { entries: HashMap::new() }
    }

    /// The caller checks that the owner session exists while holding the
    /// enclosing registry lock. IDs come from that registry's monotonic source.
    pub(crate) fn admit(&mut self, owner: u64, id: u64, control: C) -> Option<Arc<DownloadJob<C>>> {
        if owner == 0 || id == 0 || self.entries.len() >= MAX_ACTIVE
            || self.entries.contains_key(&owner) || self.entries.values().any(|entry| entry.id == id)
        {
            return None;
        }
        let job = Arc::new(DownloadJob { lifecycle: DownloadLifecycle::new(), control, result: AtomicI32::new(i32::MIN) });
        self.entries.insert(owner, JobEntry { id, job: job.clone() });
        Some(job)
    }

    pub(crate) fn job(&self, owner: u64, id: u64) -> Option<&Arc<DownloadJob<C>>> {
        self.entries.get(&owner).filter(|entry| entry.id == id).map(|entry| &entry.job)
    }

    /// Called under the same enclosing registry lock as removal of the
    /// live session. It revokes new publication, not occupied capacity.
    pub(crate) fn detach(&mut self, owner: u64) -> Option<Arc<DownloadJob<C>>> {
        let entry = self.entries.get(&owner)?;
        if entry.job.result().is_some() {
            self.entries.remove(&owner);
            None
        } else {
            Some(entry.job.clone())
        }
    }

    /// Compare identity as well as IDs. Only the worker cleaning up a job
    /// can remove its slot; a late completion cannot release a newer slot.
    pub(crate) fn worker_finished(&mut self, owner: u64, id: u64, job: &Arc<DownloadJob<C>>) -> bool {
        if self.job(owner, id).is_some_and(|registered| Arc::ptr_eq(registered, job)) {
            self.entries.remove(&owner);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revoked_worker_still_holds_global_capacity_until_cleanup() {
        let mut slots = DownloadSlots::new();
        let a = slots.admit(1, 21, ()).unwrap();
        let _b = slots.admit(2, 22, ()).unwrap();
        assert!(slots.admit(3, 23, ()).is_none());
        assert!(slots.detach(1).unwrap().lifecycle.cancel());
        assert!(slots.admit(3, 23, ()).is_none());
        assert!(!a.lifecycle.verified());
        assert!(slots.worker_finished(1, 21, &a));
        assert!(slots.admit(3, 23, ()).is_some());
    }

    #[test]
    fn owner_and_identity_must_match_for_cleanup() {
        let mut slots = DownloadSlots::new();
        let a = slots.admit(1, 21, ()).unwrap();
        assert!(slots.admit(1, 22, ()).is_none());
        assert!(slots.admit(2, 21, ()).is_none());
        let b = slots.admit(2, 22, ()).unwrap();
        assert!(!slots.worker_finished(2, 21, &a));
        assert!(!slots.worker_finished(1, 21, &b));
        assert!(!slots.worker_finished(1, 22, &a));
        assert!(slots.worker_finished(1, 21, &a));
        let next = slots.admit(1, 23, ()).unwrap();
        assert!(!slots.worker_finished(1, 21, &a));
        assert!(!slots.worker_finished(1, 23, &a));
        assert!(slots.worker_finished(1, 23, &next));
    }

    #[test]
    fn detach_reclaims_a_completed_uncollected_result() {
        let mut slots = DownloadSlots::new();
        let a = slots.admit(1, 21, ()).unwrap();
        assert_eq!(a.result(), None);
        a.finish(0);
        assert!(slots.detach(1).is_none());
        assert!(slots.admit(1, 22, ()).is_some());
    }

    #[test]
    fn revoke_cannot_relabel_an_admitted_publication() {
        let mut slots = DownloadSlots::new();
        let a = slots.admit(1, 21, ()).unwrap();
        assert!(a.lifecycle.verified());
        assert!(a.lifecycle.begin_publication());
        assert!(!slots.detach(1).unwrap().lifecycle.cancel());
        assert!(a.lifecycle.publication_finished(false));
        assert!(slots.worker_finished(1, 21, &a));
    }
}
