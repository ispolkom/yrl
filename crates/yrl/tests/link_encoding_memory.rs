use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    future::Future,
    task::{Context, Poll, Waker},
};
use yrl::{link::Link, resources::{ResourceLimits, ResourceManager}, wire::{Frame, PING}};

const PAYLOAD: usize = 60_000;
// Track only the full encoded buffer and only on the polling test thread.
thread_local! { static COUNT: Cell<Option<usize>> = const { Cell::new(None) }; }
struct Tracking;
unsafe impl GlobalAlloc for Tracking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == PAYLOAD + 5 {
            let _ = COUNT.try_with(|n| n.set(n.get().map(|n| n + 1)));
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}
#[global_allocator]
static ALLOC: Tracking = Tracking;

async fn copies_while_waiting(link: &Link, count: usize) -> usize {
    let frame = Frame::new(PING, 0, vec![7; PAYLOAD]);
    let mut pushes: Vec<_> = (0..count).map(|_| Box::pin(link.push(&frame))).collect();
    let mut cx = Context::from_waker(Waker::noop());
    let mut pending = 0;
    COUNT.with(|n| n.set(Some(0)));
    for push in &mut pushes {
        pending += usize::from(push.as_mut().poll(&mut cx).is_pending());
    }
    let copies = COUNT.with(|n| n.replace(None).unwrap());
    assert_eq!(pending, count);
    println!("pending producers={count}; full-size copies={copies}");
    link.close();
    for push in &mut pushes {
        assert!(tokio::time::timeout(std::time::Duration::from_secs(2), push.as_mut()).await.unwrap().is_err());
    }
    copies
}

#[tokio::test]
async fn local_window_waiters_do_not_copy_the_payload() {
    let link = Link::new(PAYLOAD + 5);
    link.push(&Frame::new(PING, 0, vec![1; PAYLOAD])).await.unwrap();
    assert_eq!(copies_while_waiting(&link, 32).await, 0);
}

#[tokio::test]
async fn budget_waiters_do_not_copy_the_payload() {
    let manager = std::sync::Arc::new(ResourceManager::new(ResourceLimits::default()).unwrap());
    let session = manager.try_session(b"device", "account", 1, 1, 1).unwrap();
    let budget = session.link_budget();
    let link = Link::new_budgeted(2 * (PAYLOAD + 5), budget.clone());
    let mut reserves = Vec::new();
    loop {
        let mut f = Box::pin(budget.reserve(PAYLOAD + 5, true));
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(Ok(p)) => reserves.push(p),
            Poll::Pending => break,
            Poll::Ready(Err(())) => panic!("unexpected budget error"),
        }
    }
    assert_eq!(copies_while_waiting(&link, 32).await, 0);
    drop(reserves);
    assert_eq!(manager.usage().link_bytes, 0);
}
