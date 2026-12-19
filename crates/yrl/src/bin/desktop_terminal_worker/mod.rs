//! Experimental opt-in local terminal mode. No GTK uses it yet.
//! Authentication and PTY traffic reuse the ordinary YRL Client.
use super::desktop_terminal_frames::{
    Command, CommandHeader, Event, COMMAND_HEADER, MAX_INPUT, MAX_OUTPUT,
};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, watch};
use yrl::client::{Client, PtyEvent};
use yrl::desktop_session::DesktopSessionEnd;
use zeroize::Zeroizing;

pub(super) const HELLO: [u8; 8] = *b"YRLT\0\x01\0\0";
const QUEUE_LIMIT: usize = 8;
const PIPE_TIMEOUT: Duration = Duration::from_secs(1);

enum Input {
    Open(u16, u16),
    Bytes(Zeroizing<Vec<u8>>),
    Resize(u16, u16),
    Close,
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

fn feed_commands(mut input: File, stop: watch::Sender<bool>, tx: mpsc::Sender<Input>) {
    let mut buffer = Zeroizing::new([0; MAX_INPUT]);
    while let Some(command) = next_command(&mut input, &mut buffer) {
        buffer.fill(0);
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

    async fn hello(&self) -> bool {
        matches!(
            tokio::time::timeout(PIPE_TIMEOUT, self.part(&HELLO)).await,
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
                    Some(Input::Open(_, _)) | None => return out.event(Event::Failed).await,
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

pub(super) fn run(mut input: File) {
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
    if !runtime.block_on(out.hello()) {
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
    let (tx, rx) = mpsc::channel(QUEUE_LIMIT);
    let Ok(_reader) = std::thread::Builder::new()
        .name("yrl-terminal-pipe".into())
        .spawn(move || feed_commands(input, stop, tx))
    else {
        let _ = runtime.block_on(out.send(22, &[6]));
        return;
    };
    // Pessimistic flag during the activity: if stop cancels a partial write,
    // do not append another frame onto an ambiguous stream.
    let pipe_clean = std::cell::Cell::new(true);
    let end = runtime.block_on(request.run_with_authenticated_task(watch, |client| {
        let out = Arc::clone(&out);
        let clean = &pipe_clean;
        async move {
            clean.set(false);
            let result = terminal(client, rx, out).await;
            clean.set(result);
        }
    }));
    if pipe_clean.get() {
        let _ = runtime.block_on(out.send(22, &[end_code(end)]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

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
