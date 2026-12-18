use std::sync::atomic::{AtomicU8, Ordering};

const RECEIVING: u8 = 0;
const VERIFIED: u8 = 1;
const PUBLISHING: u8 = 2;
const PUBLISHED: u8 = 3;
const CANCELLED: u8 = 4;
const FAILED: u8 = 5;

/// An individual staged download. No transition itself performs file I/O.
/// Callers mark verification only after every byte and the server hash agree.
pub(crate) struct DownloadLifecycle(AtomicU8);

impl DownloadLifecycle {
    pub(crate) fn new() -> Self {
        Self(AtomicU8::new(RECEIVING))
    }

    fn transition(&self, from: u8, to: u8) -> bool {
        self.0.compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    pub(crate) fn finishing(&self) -> bool { self.0.load(Ordering::Acquire) == PUBLISHING }
    pub(crate) fn was_cancelled(&self) -> bool { self.0.load(Ordering::Acquire) == CANCELLED }

    pub(crate) fn verified(&self) -> bool {
        self.transition(RECEIVING, VERIFIED)
    }

    // The owner/disconnect check and this non-blocking transition belong
    // under the same short session-registry lock. The subsequent native
    // single-volume, no-replace rename must be done outside that lock.
    pub(crate) fn begin_publication(&self) -> bool {
        self.transition(VERIFIED, PUBLISHING)
    }

    pub(crate) fn publication_finished(&self, committed: bool) -> bool {
        self.transition(PUBLISHING, if committed { PUBLISHED } else { FAILED })
    }

    // True means no publication has been or can be admitted. Once the move
    // is admitted, the actual outcome must be awaited, not called cancelled.
    pub(crate) fn cancel(&self) -> bool {
        self.stop_before_publication(CANCELLED)
    }

    pub(crate) fn transfer_failed(&self) -> bool {
        self.stop_before_publication(FAILED)
    }

    fn stop_before_publication(&self, to: u8) -> bool {
        loop {
            let from = self.0.load(Ordering::Acquire);
            if from == to {
                return true;
            }
            if !matches!(from, RECEIVING | VERIFIED) {
                return false;
            }
            if self.transition(from, to) {
                return true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Barrier, thread};

    #[test]
    fn only_a_verified_file_can_claim_publication() {
        let d = DownloadLifecycle::new();
        assert!(!d.begin_publication());
        assert!(!d.publication_finished(true));
        assert!(d.verified());
        assert!(!d.verified());
        assert!(d.begin_publication());
        assert!(!d.begin_publication());
        assert!(!d.cancel());
        assert!(d.publication_finished(true));
        assert!(!d.publication_finished(false));
        assert!(!d.cancel());
    }

    #[test]
    fn cancel_during_transfer_discards_late_verification() {
        let d = DownloadLifecycle::new();
        assert!(d.cancel());
        assert!(d.cancel());
        assert!(!d.verified());
        assert!(!d.begin_publication());
        assert!(!d.transfer_failed());
    }

    #[test]
    fn cancel_after_verification_still_forbids_publication() {
        let d = DownloadLifecycle::new();
        assert!(d.verified());
        assert!(d.cancel());
        assert!(!d.begin_publication());
        assert!(!d.publication_finished(true));
    }

    #[test]
    fn transfer_and_save_failures_have_no_success_path() {
        let d = DownloadLifecycle::new();
        assert!(d.transfer_failed());
        assert!(!d.verified());
        assert!(!d.begin_publication());
        let d = DownloadLifecycle::new();
        assert!(d.verified());
        assert!(d.begin_publication());
        assert!(d.publication_finished(false));
        assert!(!d.publication_finished(true));
        assert!(!d.begin_publication());
        assert!(!d.cancel());
    }

    #[test]
    fn concurrent_cancel_and_publication_have_exactly_one_winner() {
        for _ in 0..128 {
            let d = DownloadLifecycle::new();
            assert!(d.verified());
            let start = Barrier::new(2);
            thread::scope(|s| {
                let cancel = s.spawn(|| {
                    start.wait();
                    d.cancel()
                });
                start.wait();
                let publish = d.begin_publication();
                assert_ne!(publish, cancel.join().unwrap());
                assert_eq!(publish, d.publication_finished(publish));
            });
        }
    }
}
