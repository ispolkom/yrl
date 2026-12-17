//! Work-conserving network fairness.
//!
//! A flow may write one configurable quantum and then yields to another waiting flow.  There is no
//! clock and no token rate: with no contention acquisition is immediate, so this mechanism cannot
//! impose an artificial bandwidth ceiling.  Interactive/control turns have a protected lane, with
//! a bounded burst so sustained control traffic cannot starve normal data forever.
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;

const INTERACTIVE_BURST: u8 = 8;

#[derive(Default)]
struct FlowWaiters {
    interactive: VecDeque<oneshot::Sender<NetworkTurn>>,
    normal: VecDeque<oneshot::Sender<NetworkTurn>>,
}

#[derive(Default)]
struct State {
    owned: bool,
    last_flow: Option<u64>,
    interactive_burst: u8,
    interactive: VecDeque<u64>,
    normal: VecDeque<u64>,
    waiters: HashMap<u64, FlowWaiters>,
}

pub struct FairNetwork {
    quantum: usize,
    state: Mutex<State>,
}

impl FairNetwork {
    pub fn new(quantum: usize) -> Arc<FairNetwork> {
        assert!(quantum > 0, "network fairness quantum must be non-zero");
        Arc::new(FairNetwork { quantum, state: Mutex::new(State::default()) })
    }

    pub fn flow(self: &Arc<Self>, id: u64) -> NetworkFlow {
        NetworkFlow { scheduler: self.clone(), id }
    }

    fn enqueue(st: &mut State, id: u64, interactive: bool, tx: oneshot::Sender<NetworkTurn>) {
        let waiters = st.waiters.entry(id).or_default();
        let queue = if interactive { &mut waiters.interactive } else { &mut waiters.normal };
        if queue.is_empty() {
            if interactive { st.interactive.push_back(id) } else { st.normal.push_back(id) };
        }
        queue.push_back(tx);
    }

    fn pop_flow(order: &mut VecDeque<u64>, last: Option<u64>) -> Option<u64> {
        if order.len() > 1 && order.front().copied() == last {
            let id = order.pop_front().unwrap();
            order.push_back(id);
        }
        order.pop_front()
    }

    fn grant_next(self: &Arc<Self>) {
        loop {
            let (tx, previous_flow, previous_burst) = {
                let mut st = self.state.lock().unwrap();
                loop {
                    let interactive = !st.interactive.is_empty()
                        && (st.normal.is_empty() || st.interactive_burst < INTERACTIVE_BURST);
                    let last = st.last_flow;
                    let id = if interactive {
                        Self::pop_flow(&mut st.interactive, last)
                    } else {
                        Self::pop_flow(&mut st.normal, last)
                    };
                    let Some(id) = id else {
                        st.owned = false;
                        st.interactive_burst = 0;
                        return;
                    };
                    let Some((tx, requeue, empty)) = st.waiters.get_mut(&id).and_then(|waiters| {
                        let queue = if interactive { &mut waiters.interactive } else { &mut waiters.normal };
                        let tx = queue.pop_front()?;
                        Some((tx, !queue.is_empty(), waiters.interactive.is_empty() && waiters.normal.is_empty()))
                    }) else { continue };
                    if requeue {
                        if interactive { st.interactive.push_back(id) } else { st.normal.push_back(id) };
                    }
                    if empty { st.waiters.remove(&id); }
                    let previous = (st.last_flow, st.interactive_burst);
                    st.owned = true;
                    st.last_flow = Some(id);
                    st.interactive_burst = if interactive { st.interactive_burst.saturating_add(1) } else { 0 };
                    break (tx, previous.0, previous.1);
                }
            };
            // Publish the RAII token itself, outside the state lock. If its
            // receiver disappears after publication, dropping the token
            // advances the queue even if the future never polls again.
            let turn = NetworkTurn { scheduler: Some(self.clone()) };
            match tx.send(turn) {
                Ok(()) => return,
                Err(mut undelivered) => {
                    // Nothing acquired this token. Skip the cancelled waiter
                    // iteratively and do not consume its dispatch position.
                    let _ = undelivered.scheduler.take();
                    let mut st = self.state.lock().unwrap();
                    st.last_flow = previous_flow;
                    st.interactive_burst = previous_burst;
                }
            }
        }
    }

}

#[derive(Clone)]
pub struct NetworkFlow {
    scheduler: Arc<FairNetwork>,
    id: u64,
}

impl NetworkFlow {
    pub async fn turn(&self, interactive: bool) -> Result<NetworkTurn, ()> {
        let rx = {
            let mut st = self.scheduler.state.lock().unwrap();
            if !st.owned && st.interactive.is_empty() && st.normal.is_empty() {
                st.owned = true;
                st.last_flow = Some(self.id);
                st.interactive_burst = if interactive { 1 } else { 0 };
                None
            } else {
                let (tx, rx) = oneshot::channel();
                FairNetwork::enqueue(&mut st, self.id, interactive, tx);
                Some(rx)
            }
        };
        if let Some(rx) = rx {
            return rx.await.map_err(|_| ());
        }
        Ok(NetworkTurn { scheduler: Some(self.scheduler.clone()) })
    }

    pub async fn write_all<W: AsyncWrite + Unpin>(&self, w: &mut W, data: &[u8], interactive: bool) -> std::io::Result<()> {
        for chunk in data.chunks(self.scheduler.quantum) {
            let turn = self.turn(interactive).await.map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "network scheduler closed"))?;
            // The turn orders dispatch, not completion. A peer whose kernel write blocks must
            // backpressure only its own flow rather than retain the global scheduler.
            drop(turn);
            w.write_all(chunk).await?;
        }
        Ok(())
    }

    /// Write a length-prefixed message without copying the ciphertext when
    /// the writer supports scatter/gather. The prefix occupies bytes in the
    /// first quantum, exactly as with a contiguous frame.
    pub(crate) async fn write_length_prefixed<W: AsyncWrite + Unpin>(
        &self, w: &mut W, prefix: &[u8; 2], data: &[u8], interactive: bool,
    ) -> std::io::Result<()> {
        let quantum = self.scheduler.quantum;
        if !w.is_write_vectored() || quantum <= prefix.len() {
            let mut out = Vec::with_capacity(prefix.len() + data.len());
            out.extend_from_slice(prefix);
            out.extend_from_slice(data);
            return self.write_all(w, &out, interactive).await;
        }
        let first = (quantum - prefix.len()).min(data.len());
        let (mut front, rest) = data.split_at(first);
        let mut head = prefix.as_slice();
        let turn = self.turn(interactive).await.map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "network scheduler closed"))?;
        drop(turn);
        while !head.is_empty() && !front.is_empty() {
            use std::io::IoSlice;
            let n = w.write_vectored(&[IoSlice::new(head), IoSlice::new(front)]).await?;
            if n == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            if n < head.len() {
                head = &head[n..];
            } else {
                front = &front[n - head.len()..];
                head = &[];
            }
        }
        if !head.is_empty() {
            w.write_all(head).await?;
        }
        if !front.is_empty() {
            w.write_all(front).await?;
        }
        self.write_all(w, rest, interactive).await
    }

    /// Charge already-read bytes through the same fair queue. This makes sustained inbound work
    /// yield between quanta and lets TCP/UDP backpressure propagate without holding a turn while an
    /// idle or slow peer is awaited.
    pub async fn charge(&self, bytes: usize, interactive: bool) -> Result<(), ()> {
        let turns = bytes.max(1).div_ceil(self.scheduler.quantum);
        for _ in 0..turns {
            drop(self.turn(interactive).await?);
        }
        Ok(())
    }
}

pub struct NetworkTurn {
    scheduler: Option<Arc<FairNetwork>>,
}

impl Drop for NetworkTurn {
    fn drop(&mut self) {
        if let Some(scheduler) = self.scheduler.take() {
            scheduler.grant_next();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancellation_before_grant_does_not_consume_an_interactive_turn() {
        use std::{future::Future, task::{Context, Waker}};
        let scheduler = FairNetwork::new(1024);
        let owner = scheduler.flow(1).turn(false).await.unwrap();
        let skipped = scheduler.flow(2);
        let live = scheduler.flow(3);
        let mut skipped_wait = Box::pin(skipped.turn(true));
        let mut live_wait = Box::pin(live.turn(true));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(skipped_wait.as_mut().poll(&mut cx).is_pending());
        assert!(live_wait.as_mut().poll(&mut cx).is_pending());
        drop(skipped_wait);
        drop(owner);
        let turn = tokio::time::timeout(std::time::Duration::from_secs(1), live_wait)
            .await.unwrap().unwrap();
        {
            let state = scheduler.state.lock().unwrap();
            assert_eq!(state.last_flow, Some(3));
            assert_eq!(state.interactive_burst, 1);
        }
        drop(turn);
        assert!(!scheduler.state.lock().unwrap().owned);
    }

    #[tokio::test]
    async fn cancelling_a_granted_but_unpolled_turn_restores_scheduler_capacity() {
        use std::{future::Future, task::{Context, Waker}};
        let scheduler = FairNetwork::new(1024);
        let owner = scheduler.flow(1).turn(false).await.unwrap();
        let second = scheduler.flow(2);
        let mut queued = Box::pin(second.turn(false));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(queued.as_mut().poll(&mut cx).is_pending());
        drop(owner); // transfers the turn to the queued future
        drop(queued); // no subsequent poll takes ownership from its mailbox
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), scheduler.flow(3).turn(false)).await
                .is_ok_and(|r| r.is_ok()),
            "cancelling the granted future must return scheduler capacity",
        );
    }

    #[tokio::test]
    async fn idle_capacity_is_immediate_and_waiting_flows_rotate() {
        let scheduler = FairNetwork::new(16 * 1024);
        let a = scheduler.flow(1);
        let b = scheduler.flow(2);
        let first = a.turn(false).await.unwrap();
        let a_wait = tokio::spawn({ let a = a.clone(); async move { a.turn(false).await.unwrap() } });
        let b_wait = tokio::spawn({ let b = b.clone(); async move { b.turn(false).await.unwrap() } });
        tokio::task::yield_now().await;
        drop(first);
        let b_turn = tokio::time::timeout(std::time::Duration::from_millis(50), b_wait).await.expect("another flow goes before the previous owner").unwrap();
        assert!(!a_wait.is_finished());
        drop(b_turn);
        drop(a_wait.await.unwrap());
        assert!(a.turn(false).await.is_ok(), "without contention no timer or rate cap is involved");
    }

    #[tokio::test]
    async fn control_turn_precedes_queued_bulk() {
        let scheduler = FairNetwork::new(1024);
        let owner = scheduler.flow(1).turn(false).await.unwrap();
        let bulk = scheduler.flow(2);
        let control = scheduler.flow(3);
        let bulk = tokio::spawn(async move { bulk.turn(false).await.unwrap() });
        let control = tokio::spawn(async move { control.turn(true).await.unwrap() });
        tokio::task::yield_now().await;
        drop(owner);
        let control_turn = tokio::time::timeout(std::time::Duration::from_millis(50), control).await.expect("control has a protected lane").unwrap();
        assert!(!bulk.is_finished());
        drop(control_turn);
        drop(bulk.await.unwrap());
    }
}
