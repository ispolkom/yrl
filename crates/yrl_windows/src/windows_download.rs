use crate::{directory_snapshot, handles, runtime, windows_handles::download_slots::DownloadJob,
    windows_save::{PrivateSave, SaveError}, windows_save_path, NEXT};
use std::{slice, str, sync::{atomic::Ordering, Arc}, time::Duration};
use yrl::client::{Client, TransferControl};

const MAX_FILE: u64 = 512 * 1024 * 1024;
const WAIT: Duration = Duration::from_secs(8);
// The server still hashes and syncs the file and directory after byte progress
// reaches 100%. Concurrent 512 MiB writes on the lab guest exceeded WAIT here.
const UPLOAD_RECEIPT_WAIT: Duration = Duration::from_secs(30);
const TOTAL_WAIT: Duration = Duration::from_secs(300);
const INVALID: i32 = -1;
const LOST: i32 = -2;
const BUSY: i32 = -3;
const CANCELLED: i32 = -4;
const UNSAFE_LOCATION: i32 = -5;
const NOT_RECEIVED: i32 = -6;
const EXISTS: i32 = -7;
const DISK: i32 = -8;
const DEADLINE: i32 = -9;

fn save_error(err: SaveError) -> i32 {
    match err {
        SaveError::UnsafeLocation => UNSAFE_LOCATION, SaveError::Exists => EXISTS, SaveError::Disk => DISK,
    }
}

/// Starts a download on an existing authenticated session. Inputs are copied
/// before returning; the destination is explicit UTF-8 chosen by the local UI.
/// Remote bytes are sent to YRL only, never used to name a local file.
/// Returns a positive handle or negative error.
#[no_mangle]
pub unsafe extern "C" fn yrl_win_download_start(
    session: i64, remote: *const u8, remote_len: usize, target: *const u8, target_len: usize,
) -> i64 {
    unsafe { start_transfer(session, remote, remote_len, target, target_len, false) }
}

#[no_mangle]
pub unsafe extern "C" fn yrl_win_upload_start(
    session: i64, remote: *const u8, remote_len: usize, source: *const u8, source_len: usize,
) -> i64 {
    unsafe { start_transfer(session, remote, remote_len, source, source_len, true) }
}

fn lookup(session: i64) -> Option<Arc<Client>> {
    handles().lock().ok()?.sessions.get(&u64::try_from(session).ok()?).cloned()
}

#[no_mangle]
pub extern "C" fn yrl_win_create_support(session: i64) -> i32 {
    let (Some(rt), Some(client)) = (runtime(), lookup(session)) else { return 0; };
    i32::from(rt.block_on(client.supports_create_only(Duration::from_secs(2))))
}

#[no_mangle]
pub extern "C" fn yrl_win_transport_state(session: i64) -> i32 {
    lookup(session).map_or(0, |client| {
        if client.session_lost() { 0 }
        else if client.connection_diagnostics().current.is_some() { 2 }
        else { 1 }
    })
}

unsafe fn start_transfer(session: i64, remote: *const u8, remote_len: usize,
    target: *const u8, target_len: usize, upload: bool) -> i64 {
    if session <= 0 || remote.is_null() || target.is_null() || remote_len == 0
        || remote_len > directory_snapshot::MAX_PATH || target_len == 0 || target_len > 960
    { return INVALID.into(); }
    let path = unsafe { slice::from_raw_parts(remote, remote_len) };
    let Ok(target) = str::from_utf8(unsafe { slice::from_raw_parts(target, target_len) }) else {
        return INVALID.into();
    };
    if !directory_snapshot::path_input_ok(path) || path.first() != Some(&b'/')
        || windows_save_path::split(target).is_none()
    { return INVALID.into(); }
    let Some(rt) = runtime() else { return LOST.into(); };
    let owner = session as u64;
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    if id > i64::MAX as u64 { return LOST.into(); }
    let (client, job) = {
        let Ok(mut r) = handles().lock() else { return LOST.into(); };
        let Some(client) = r.sessions.get(&owner).cloned() else { return LOST.into(); };
        let control = TransferControl::new(Some(MAX_FILE)).with_upload_receipt_wait(UPLOAD_RECEIPT_WAIT);
        let Some(job) = r.downloads.admit(owner, id, control) else {
            return BUSY.into();
        };
        (client, job)
    };
    let path = path.to_vec();
    let target = target.to_owned();
    rt.spawn(async move {
        let result = if upload { send_file(&client, &job, path, target).await }
            else { run(owner, id, client, &job, path, target).await };
        if let Ok(mut r) = handles().lock() {
            job.finish(result);
            if !r.sessions.contains_key(&owner) {
                r.downloads.worker_finished(owner, id, &job);
            }
        }
    });
    id as i64
}

async fn send_file(client: &Client, job: &DownloadJob<TransferControl>, remote: Vec<u8>,
    source: String) -> i32 {
    if !client.supports_create_only(Duration::from_secs(2)).await { return -11; }
    let source = std::path::Path::new(&source);
    let transfer = client.put_file_create_controlled(source, &remote, WAIT, &job.control);
    tokio::pin!(transfer);
    let result = tokio::select! {
        result = &mut transfer => result,
        _ = tokio::time::sleep(TOTAL_WAIT) => {
            job.control.cancel();
            transfer.await
        }
    };
    match result {
        Ok(_) => 0,
        Err(error) if error.downcast_ref::<yrl::client::ServerError>()
            .is_some_and(|error| error.0 == yrl::fswire::E_EXISTS) => EXISTS,
        Err(_) => -10,
    }
}

async fn run(owner: u64, id: u64, client: Arc<Client>, job: &Arc<DownloadJob<TransferControl>>,
    path: Vec<u8>, target: String,
) -> i32 {
    if job.lifecycle.was_cancelled() { return CANCELLED; }
    let save = match tokio::task::spawn_blocking(move || PrivateSave::prepare(&target)).await {
        Ok(Ok(save)) => save,
        Ok(Err(err)) if !job.lifecycle.was_cancelled() => {
            job.lifecycle.transfer_failed();
            return save_error(err);
        }
        Err(_) if !job.lifecycle.was_cancelled() => {
            job.lifecycle.transfer_failed();
            return DISK;
        }
        _ => return CANCELLED,
    };
    // Do not drop the receive future once started: it may be waiting for
    // a hashing worker that still owns staged data. Cancellation wakes it
    // and the slot stays occupied through hash completion and cleanup.
    let (received, timed_out) = {
        let receive = client.get_file_controlled(&path, save.payload(), WAIT, &job.control);
        tokio::pin!(receive);
        tokio::select! {
            result = &mut receive => (result.is_ok(), false),
            _ = tokio::time::sleep(TOTAL_WAIT) => {
                let won = job.lifecycle.cancel();
                if won { job.control.cancel(); }
                let _ = receive.await;
                (false, true)
            }
        }
    };
    if !received {
        let result = if timed_out { DEADLINE } else if job.lifecycle.transfer_failed() {
            NOT_RECEIVED
        } else { CANCELLED };
        let _ = tokio::task::spawn_blocking(move || drop(save)).await;
        return result;
    }
    let allowed = job.lifecycle.verified() && handles().lock().ok().is_some_and(|r| {
        r.sessions.get(&owner).is_some_and(|active| Arc::ptr_eq(active, &client))
            && r.downloads.job(owner, id).is_some_and(|active| Arc::ptr_eq(active, job))
            && job.lifecycle.begin_publication()
    });
    if !allowed {
        let _ = tokio::task::spawn_blocking(move || drop(save)).await;
        return CANCELLED;
    }
    let result = tokio::task::spawn_blocking(move || save.publish()).await;
    let committed = matches!(result, Ok(Ok(())));
    job.lifecycle.publication_finished(committed);
    match result { Ok(Ok(())) => 0, Ok(Err(err)) => save_error(err), Err(_) => DISK }
}

/// 1 = receiving/preparing, 2 = publishing/cleanup, 0 = saved. Negative
/// terminal codes explain a refusal. A terminal result is consumed on read.
#[no_mangle]
pub unsafe extern "C" fn yrl_win_download_poll(
    session: i64, handle: i64, done: *mut u64, total: *mut u64,
) -> i32 {
    if session <= 0 || handle <= 0 || done.is_null() || total.is_null() { return INVALID; }
    let (owner, id) = (session as u64, handle as u64);
    let Ok(mut r) = handles().lock() else { return LOST; };
    let Some(job) = r.downloads.job(owner, id).cloned() else { return LOST; };
    let (n, size) = job.control.snapshot();
    unsafe { done.write(n); total.write(size); }
    if let Some(result) = job.result() {
        r.downloads.worker_finished(owner, id, &job);
        return result;
    }
    if job.lifecycle.finishing() { 2 } else { 1 }
}

/// 1 if publication has been prevented, 0 if its final outcome must be awaited.
#[no_mangle]
pub extern "C" fn yrl_win_download_cancel(session: i64, handle: i64) -> i32 {
    if session <= 0 || handle <= 0 { return INVALID; }
    let Ok(r) = handles().lock() else { return LOST; };
    let Some(job) = r.downloads.job(session as u64, handle as u64) else { return LOST; };
    if job.lifecycle.cancel() { job.control.cancel(); 1 } else { 0 }
}
