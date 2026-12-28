//! Local terminal and files modes for the Linux desktop helper.
use super::desktop_terminal_frames::{
    Command, CommandHeader, Event, COMMAND_HEADER, MAX_INPUT, MAX_OUTPUT,
};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, watch};
use yrl::client::{Client, PtyEvent, TransferControl};
use yrl::desktop_download_codec::{self as download, DownloadCommand, DownloadResult};
use yrl::desktop_save::{DesktopSave, Publication};
use yrl::desktop_session::DesktopSessionEnd;
use yrl::local_directory::{self, DirectoryError};
use zeroize::Zeroizing;

pub(super) const HELLO: [u8; 8] = *b"YRLT\0\x01\0\0";
pub(super) const CATALOG_HELLO: [u8; 8] = *b"YRLF\0\x01\0\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    Terminal,
    Catalog,
    Files,
    FilesV3,
}

impl Mode {
    pub(super) fn from_header(header: [u8; 8]) -> Option<Self> {
        match header {
            HELLO => Some(Self::Terminal),
            CATALOG_HELLO => Some(Self::Catalog),
            download::HELLO => Some(Self::Files),
            download::FILES_V3 => Some(Self::FilesV3),
            _ => None,
        }
    }

    fn header(self) -> &'static [u8; 8] {
        match self {
            Self::Terminal => &HELLO,
            Self::Catalog => &CATALOG_HELLO,
            Self::Files => &download::HELLO,
            Self::FilesV3 => &download::FILES_V3,
        }
    }
}
const QUEUE_LIMIT: usize = 8;
const PIPE_TIMEOUT: Duration = Duration::from_secs(1);

enum Input {
    Open(u16, u16),
    Bytes(Zeroizing<Vec<u8>>),
    Resize(u16, u16),
    Close,
    List(Vec<u8>),
    Download(Vec<u8>, PathBuf),
    Upload(Vec<u8>, PathBuf),
    CancelDownload,
}

fn next_command(input: &mut impl Read, buffer: &mut [u8; MAX_INPUT]) -> Option<Input> {
    let mut raw = [0; COMMAND_HEADER];
    input.read_exact(&mut raw).ok()?;
    let header = CommandHeader::parse(raw).ok()?;
    let bytes = &mut buffer[..header.payload_len()];
    input.read_exact(bytes).ok()?;
    match header.decode(bytes).ok()? {
        Command::Open { rows, cols } => Some(Input::Open(rows, cols)),
        Command::Input(bytes) => Some(Input::Bytes(Zeroizing::new(bytes.to_vec()))),
        Command::Resize { rows, cols } => Some(Input::Resize(rows, cols)),
        Command::Close => Some(Input::Close),
    }
}

fn next_files_command(input: &mut impl Read, buffer: &mut [u8], mode: Mode) -> Option<Input> {
    let mut raw = [0; COMMAND_HEADER];
    input.read_exact(&mut raw).ok()?;
    let size = usize::from(u16::from_be_bytes([raw[1], raw[2]]));
    if raw[0] == 5 {
        if size == 0 || size > local_directory::MAX_PATH {
            return None;
        }
        let bytes = buffer.get_mut(..size)?;
        input.read_exact(bytes).ok()?;
        return local_directory::path_input_ok(bytes).then(|| Input::List(bytes.to_vec()));
    }
    let sending = mode == Mode::FilesV3 && raw[0] == download::UPLOAD_START;
    let kind = if sending { download::START } else { raw[0] };
    if mode == Mode::Catalog || !download::command_length_ok(kind, size) {
        return None;
    }
    let bytes = buffer.get_mut(..size)?;
    input.read_exact(bytes).ok()?;
    match download::decode_command(kind, bytes).ok()? {
        DownloadCommand::Start { remote, local } => {
            let path = PathBuf::from(std::ffi::OsString::from_vec(local.to_vec()));
            Some(if sending { Input::Upload(remote.to_vec(), path) } else { Input::Download(remote.to_vec(), path) })
        },
        DownloadCommand::Cancel => Some(Input::CancelDownload),
    }
}

fn feed_commands(mut input: File, stop: watch::Sender<bool>, tx: mpsc::Sender<Input>, mode: Mode) {
    let mut terminal = Zeroizing::new([0; MAX_INPUT]);
    let mut files = Zeroizing::new(vec![
        0;
        if matches!(mode, Mode::Files | Mode::FilesV3) {
            download::MAX_REQUEST
        } else {
            0
        }
    ]);
    while let Some(command) = match mode {
        Mode::Terminal => next_command(&mut input, &mut terminal),
        Mode::Catalog => next_files_command(&mut input, &mut terminal[..], mode),
        Mode::Files | Mode::FilesV3 => next_files_command(&mut input, &mut files, mode),
    } {
        terminal.fill(0);
        files.fill(0);
        if tx.try_send(command).is_err() {
            break; // Overload is a closed local session, never an unbounded queue.
        }
    }
    let _ = stop.send(true); // EOF, bad frame, or overload must not wait for stdout.
}

struct Pipe(AsyncFd<File>);

impl Pipe {
    fn open() -> io::Result<Self> {
        let file = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/proc/self/fd/1")?;
        if !file.metadata()?.file_type().is_fifo() {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        // SAFETY: File owns this dedicated O_NONBLOCK descriptor; it cannot
        // change its identity while registered, and Pipe never exposes it.
        Ok(Self(unsafe { AsyncFd::register(file)? }))
    }

    async fn part(&self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let mut ready = self.0.writable().await?;
            match ready.try_io(|fd| (&*fd.get_ref()).write(bytes)) {
                Ok(Ok(0)) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                Ok(Ok(n)) => bytes = &bytes[n..],
                Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(err)) => return Err(err),
                Err(_) => continue,
            }
        }
        Ok(())
    }

    async fn hello(&self, hello: &[u8; 8]) -> bool {
        matches!(
            tokio::time::timeout(PIPE_TIMEOUT, self.part(hello)).await,
            Ok(Ok(()))
        )
    }

    async fn event(&self, event: Event<'_>) -> bool {
        let mut status_bytes = [0; 4];
        match event.parts(&mut status_bytes) {
            Ok((kind, data)) => self.send(kind, data).await,
            Err(_) => false,
        }
    }

    async fn send(&self, kind: u8, bytes: &[u8]) -> bool {
        if bytes.len() > MAX_OUTPUT {
            return false;
        }
        let [hi, lo] = (bytes.len() as u16).to_be_bytes();
        let write = async {
            self.part(&[kind, hi, lo]).await?;
            self.part(bytes).await
        };
        // A partial frame can never be followed by another frame.
        matches!(tokio::time::timeout(PIPE_TIMEOUT, write).await, Ok(Ok(())))
    }
}

fn end_code(end: DesktopSessionEnd) -> u8 {
    match end {
        DesktopSessionEnd::InvalidSettings => 1,
        DesktopSessionEnd::IdentityUnavailable => 2,
        DesktopSessionEnd::ConnectionFailed => 3,
        DesktopSessionEnd::ProfileStoreUnavailable => 4,
        DesktopSessionEnd::AuthenticationFailed => 5,
        DesktopSessionEnd::StoppedLocally => 6,
        DesktopSessionEnd::SessionEnded => 7,
    }
}

/// One explicitly requested PTY. When it ends, the frontend task returns
/// and the session owner closes its Client. No local shell and no auto-reopen.
async fn terminal(
    client: Arc<Client>,
    mut commands: mpsc::Receiver<Input>,
    out: Arc<Pipe>,
) -> bool {
    if !out.send(21, &[]).await {
        return false;
    }
    let Some(Input::Open(rows, cols)) = commands.recv().await else {
        return out.event(Event::Failed).await;
    };
    let Ok(mut pty) = client.pty_open_owned(rows, cols, "xterm").await else {
        return out.event(Event::Failed).await;
    };
    // Enqueuing OPEN is not evidence that the remote PTY started.
    loop {
        tokio::select! {
            command = commands.recv() => {
                match command {
                    Some(Input::Bytes(bytes)) => if pty.write(&bytes).await.is_err() { return out.event(Event::Failed).await; },
                    Some(Input::Resize(rows, cols)) => if pty.resize(rows, cols).await.is_err() { return out.event(Event::Failed).await; },
                    Some(Input::Close) => {
                        let _ = tokio::time::timeout(Duration::from_millis(500), pty.close()).await;
                        return true;
                    }
                    Some(Input::Open(_, _) | Input::List(_) | Input::Download(_, _) | Input::Upload(_, _) | Input::CancelDownload) | None => return out.event(Event::Failed).await,
                }
            },
            event = pty.next() => match event {
                PtyEvent::Output(bytes) => for chunk in bytes.chunks(MAX_OUTPUT) {
                    if !out.event(Event::Output(chunk)).await { return false; }
                },
                PtyEvent::Exit(status) => return out.event(Event::Exit(status)).await,
                PtyEvent::SessionLost => return out.event(Event::Lost).await,
                PtyEvent::Error(_, _) | PtyEvent::Closed => return out.event(Event::Failed).await,
            }
        }
    }
}

async fn send_catalog(client: &Client, path: &[u8], out: &Pipe) -> bool {
    let snapshot = tokio::time::timeout(
        Duration::from_secs(16),
        local_directory::read(client, path, Duration::from_secs(8)),
    )
    .await;
    match snapshot {
        Ok(Ok(bytes)) => {
            if !out.send(23, &(bytes.len() as u32).to_be_bytes()).await {
                return false;
            }
            for chunk in bytes.chunks(MAX_OUTPUT) {
                if !out.send(24, chunk).await {
                    return false;
                }
            }
            out.send(26, &[]).await
        }
        error => {
            let code = if matches!(error, Ok(Err(DirectoryError::Limit))) {
                2
            } else {
                1
            };
            out.send(25, &[code]).await
        }
    }
}

// v1 retains the original no-download behavior.
async fn catalog(client: Arc<Client>, mut commands: mpsc::Receiver<Input>, out: Arc<Pipe>) -> bool {
    if !out.send(21, &[]).await {
        return false;
    }
    while let Some(Input::List(path)) = commands.recv().await {
        if !send_catalog(&client, &path, &out).await {
            return false;
        }
    }
    true
}

async fn save_download(
    client: &Client,
    remote: Vec<u8>,
    local: PathBuf,
    control: Arc<TransferControl>,
) -> DownloadResult {
    use DownloadResult::*;
    if control.cancelled() {
        return Cancelled;
    }
    let Ok(Ok(save)) = tokio::task::spawn_blocking(move || DesktopSave::new(&local)).await else {
        return Failed;
    };
    if control.cancelled() {
        return Cancelled;
    }
    if client
        .get_file_controlled(&remote, save.payload(), Duration::from_secs(15), &control)
        .await
        .is_err()
    {
        return if control.cancelled() {
            Cancelled
        } else {
            Failed
        };
    }
    // Joining this closure is required even if cancellation arrives. There is
    // no safe generic timeout that can undo an already published destination.
    match tokio::task::spawn_blocking(move || save.publish_verified(|| control.cancelled())).await {
        Ok(Ok(Publication::Durable)) => Saved,
        Ok(Ok(Publication::DirectorySyncUnconfirmed)) => SavedSyncUnconfirmed,
        Ok(Err(error)) if error.kind() == io::ErrorKind::AlreadyExists => DestinationExists,
        Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => Cancelled,
        _ => Failed,
    }
}

async fn transfer_result(
    client: &Client, remote: Vec<u8>, local: PathBuf, sending: bool, control: Arc<TransferControl>,
) -> u8 {
    if !sending {
        return save_download(client, remote, local, control).await as u8;
    }
    match client.put_file_create_controlled(&local, &remote, Duration::from_secs(15), &control).await {
        Ok(_) => 1,
        Err(error) if error.downcast_ref::<yrl::client::ServerError>()
            .is_some_and(|error| error.0 == yrl::fswire::E_EXISTS) => 3,
        // An interrupted session or an I/O failure may follow publication.
        Err(_) => 7,
    }
}

async fn publish_transport(client: &Client, out: &Pipe, last: &mut bool) -> bool {
    let connected = client.connection_diagnostics().current.is_some();
    if connected == *last { return true }
    *last = connected;
    out.send(download::TRANSPORT_STATE, &[u8::from(connected)]).await
}

async fn drive_download(
    client: &Client,
    remote: Vec<u8>,
    local: PathBuf,
    sending: bool,
    transport: Option<&mut bool>,
    commands: &mut mpsc::Receiver<Input>,
    out: &Pipe,
    shutdown: &mut watch::Receiver<Option<DesktopSessionEnd>>,
) -> Option<bool> {
    let control = Arc::new(TransferControl::new(Some(download::MAX_DOWNLOAD)));
    let transfer = transfer_result(client, remote, local, sending, Arc::clone(&control));
    let mut transport = transport;
    tokio::pin!(transfer);
    let absolute_limit = tokio::time::sleep(Duration::from_secs(300));
    tokio::pin!(absolute_limit);
    let mut report = tokio::time::interval(Duration::from_millis(250));
    report.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last = (0, 0);
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                control.cancel();
                transfer.await;
                return Some(true);
            }
            input = commands.recv() => {
                match input {
                    Some(Input::CancelDownload) => control.cancel(),
                    _ => {
                        // EOF or an unrelated operation during a transfer is not
                        // a command to queue another read/write.
                        control.cancel();
                        transfer.await;
                        return Some(true);
                    }
                }
            }
            result = &mut transfer => {
                if shutdown.borrow().is_some() {
                    return Some(true);
                }
                return if out.send(download::RESULT, &[result]).await {
                    None
                } else {
                    Some(false)
                };
            }
            _ = &mut absolute_limit, if !control.cancelled() => control.cancel(),
            _ = report.tick() => {
                if let Some(last) = transport.as_deref_mut() {
                    if !publish_transport(client, out, last).await {
                        control.cancel();
                        transfer.await;
                        return Some(false);
                    }
                }
                if control.cancelled() { continue; }
                let now = control.snapshot();
                if now != last {
                    if let Ok(payload) = download::progress_payload(now.0, now.1) {
                        if !out.send(download::PROGRESS, &payload).await {
                            control.cancel();
                            transfer.await;
                            return Some(false);
                        }
                        last = now;
                    }
                }
            }
        }
    }
}

async fn files(
    client: Arc<Client>,
    mut commands: mpsc::Receiver<Input>,
    out: Arc<Pipe>,
    mut shutdown: watch::Receiver<Option<DesktopSessionEnd>>,
    v3: bool,
) -> bool {
    if shutdown.borrow().is_some() {
        return true;
    }
    if !out.send(21, &[]).await {
        return false;
    }
    let create = v3 && client.supports_create_only(Duration::from_secs(1)).await;
    if v3 && !out.send(download::UPLOAD_SUPPORT, &[u8::from(create)]).await { return false; }
    let mut connected = true;
    let mut health = tokio::time::interval(Duration::from_millis(250));
    loop {
        let input = tokio::select! {
            biased;
            _ = shutdown.changed() => return true,
            input = commands.recv() => input,
            _ = health.tick(), if v3 => {
                if !publish_transport(&client, &out, &mut connected).await { return false; }
                continue;
            }
        };
        match input {
            Some(Input::List(path)) => {
                // In v2 an in-flight catalog reply is bounded and drained rather
                // than risking a partial frame followed by a session-end frame.
                if !send_catalog(&client, &path, &out).await {
                    return false;
                }
            }
            Some(Input::Upload(_, _)) if !create => {
                if !out.send(download::RESULT, &[8]).await { return false; }
            }
            Some(input @ (Input::Download(_, _) | Input::Upload(_, _))) => {
                let sending = matches!(input, Input::Upload(_, _));
                let (Input::Download(remote, local) | Input::Upload(remote, local)) = input else { unreachable!() };
                if let Some(clean) =
                    drive_download(&client, remote, local, sending, v3.then_some(&mut connected),
                        &mut commands, &out, &mut shutdown).await
                {
                    return clean;
                }
            }
            Some(Input::CancelDownload) => {} // A late cancel after a result is harmless.
            _ => return true,
        }
    }
}

pub(super) fn run(mut input: File, mode: Mode) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    let output = {
        let _guard = runtime.enter();
        Pipe::open()
    };
    let Ok(out) = output else { return };
    let out = Arc::new(out);
    if !runtime.block_on(out.hello(mode.header())) {
        return;
    }
    // The parent must receive the exact hello before sending credentials.
    // Read them unbuffered with the existing parser and erasure policy.
    let request = super::linux::read_header(&mut input)
        .and_then(|header| super::linux::read_request_body(&mut input, header));
    let Some(request) = request else {
        let _ = runtime.block_on(out.send(22, &[1]));
        return;
    };
    let (stop, watch) = watch::channel(false);
    let (tx, rx) = mpsc::channel(match mode {
        Mode::Terminal => QUEUE_LIMIT,
        Mode::Catalog => 1,
        Mode::Files | Mode::FilesV3 => 2, // An immediate Cancel may follow Start before runtime polls either.
    });
    let Ok(_reader) = std::thread::Builder::new()
        .name("yrl-terminal-pipe".into())
        .spawn(move || feed_commands(input, stop, tx, mode))
    else {
        let _ = runtime.block_on(out.send(22, &[6]));
        return;
    };
    // Pessimistic flag during the activity: if stop cancels a partial write,
    // do not append another frame onto an ambiguous stream.
    let pipe_clean = std::cell::Cell::new(true);
    let end = if matches!(mode, Mode::Files | Mode::FilesV3) {
        runtime.block_on(request.run_with_draining_task(watch, |client, shutdown| {
            let out = Arc::clone(&out);
            let clean = &pipe_clean;
            async move {
                clean.set(false);
                clean.set(files(client, rx, out, shutdown, mode == Mode::FilesV3).await);
            }
        }))
    } else {
        runtime.block_on(request.run_with_authenticated_task(watch, |client| {
            let out = Arc::clone(&out);
            let clean = &pipe_clean;
            async move {
                clean.set(false);
                let result = if mode == Mode::Terminal {
                    terminal(client, rx, out).await
                } else {
                    catalog(client, rx, out).await
                };
                clean.set(result);
            }
        }))
    };
    if pipe_clean.get() {
        let _ = runtime.block_on(out.send(22, &[end_code(end)]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn catalog_parser_keeps_raw_path_and_refuses_other_mode() {
        let mut buffer = [0; MAX_INPUT];
        assert!(
            matches!(next_files_command(&mut &b"\x05\0\x03/a\xff"[..], &mut buffer, Mode::Catalog),
            Some(Input::List(bytes)) if bytes == b"/a\xff")
        );
        for bad in [
            &b"\x05\0\0"[..],
            b"\x05\x10\x01",
            b"\x05\0\x02/\0",
            b"\x05\0\x02/",
            b"\x01\0\x04\0\x18\0\x50",
        ] {
            assert!(next_files_command(&mut &bad[..], &mut buffer, Mode::Catalog).is_none());
        }
        assert!(next_command(&mut &b"\x05\0\x01/"[..], &mut buffer).is_none());
    }

    #[test]
    fn download_requests_are_exclusive_to_the_exact_v2_hello() {
        let start = &b"\x06\0\x0b\0\x03/a\xff/tmp/x"[..];
        let cancel = &b"\x07\0\0"[..];
        let mut buffer = vec![0; download::MAX_REQUEST];
        assert_eq!(Mode::from_header(download::HELLO), Some(Mode::Files));
        assert_eq!(Mode::from_header(CATALOG_HELLO), Some(Mode::Catalog));
        assert!(Mode::from_header(*b"YRLF\0\x03\0\0").is_none());
        assert!(next_files_command(&mut &start[..], &mut buffer, Mode::Catalog).is_none());
        assert!(next_files_command(&mut &cancel[..], &mut buffer, Mode::Catalog).is_none());
        assert!(
            matches!(next_files_command(&mut &start[..], &mut buffer, Mode::Files),
            Some(Input::Download(remote, local)) if remote == b"/a\xff" && local.as_os_str() == "/tmp/x")
        );
        assert!(matches!(
            next_files_command(&mut &cancel[..], &mut buffer, Mode::Files),
            Some(Input::CancelDownload)
        ));
        assert!(next_files_command(&mut &start[..start.len() - 1], &mut buffer, Mode::Files).is_none());
        assert!(next_files_command(&mut &b"\x06\x20\x03"[..], &mut buffer, Mode::Files).is_none());
    }

    #[test]
    fn bounded_reader_accepts_one_command_and_drops_incomplete_input() {
        let mut data = Cursor::new([1, 0, 4, 0, 24, 0, 80, 2, 0, 2, 3, 5, 4, 0]);
        let mut buffer = [0; MAX_INPUT];
        assert!(matches!(
            next_command(&mut data, &mut buffer),
            Some(Input::Open(24, 80))
        ));
        assert!(
            matches!(next_command(&mut data, &mut buffer), Some(Input::Bytes(bytes)) if *bytes == [3, 5])
        );
        assert!(next_command(&mut data, &mut buffer).is_none());
    }
}
