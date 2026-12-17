use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};
use yrl::wire::{ExecReq, WireError, MAX_ARGS, MAX_ARG_LEN, MAX_FRAME};

thread_local! { static LARGE: Cell<Option<usize>> = const { Cell::new(None) }; }
struct Tracking;
unsafe impl GlobalAlloc for Tracking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() >= MAX_FRAME {
            let _ = LARGE.try_with(|n| n.set(n.get().map(|n| n + 1)));
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}
#[global_allocator]
static ALLOC: Tracking = Tracking;

#[test]
fn aggregate_overflow_is_rejected_without_building_a_large_encoding() {
    let req = ExecReq { request_id: 1, timeout_ms: 10, argv: vec![vec![b'x'; MAX_ARG_LEN]; MAX_ARGS] };
    LARGE.with(|n| n.set(Some(0)));
    let encoded = req.encode();
    let allocations = LARGE.with(|n| n.replace(None).unwrap());
    assert_eq!(encoded, Err(WireError::TooLarge));
    println!("over-limit full-frame-or-larger allocations={allocations}");
    assert_eq!(allocations, 0);
}

#[test]
fn exact_aggregate_limit_still_round_trips() {
    let mut argv = vec![vec![b'a'; MAX_ARG_LEN]; 15];
    let last = MAX_FRAME - 5 - 14 - 15 * (MAX_ARG_LEN + 2) - 2;
    argv.push(vec![b'b'; last]);
    let req = ExecReq { request_id: 3, timeout_ms: 40, argv };
    let encoded = req.encode().unwrap();
    assert_eq!(encoded.len() + 5, MAX_FRAME);
    assert_eq!(ExecReq::decode(&encoded), Ok(req));
}
