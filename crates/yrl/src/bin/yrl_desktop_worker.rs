//! Private Linux desktop helper. No credentials in argv and no network protocol changes.
#[cfg(target_os = "linux")]
mod desktop_terminal_frames;
#[cfg(target_os = "linux")]
mod desktop_terminal_worker;

#[cfg(target_os = "linux")]
mod linux {
    use serde_json::Value;
    use std::{
        fs::File,
        io::{self, Read, Write},
        os::unix::fs::FileTypeExt,
        path::PathBuf,
    };
    use tokio::sync::watch;
    use yrl::{
        desktop_session::{DesktopPasswordLogin, DesktopSessionEnd},
        wire::MAX_PASSWORD,
    };
    use zeroize::Zeroizing;

    const MAX_CONFIG: usize = 8192;
    const MAGIC: &[u8; 4] = b"YRLD";

    pub(super) fn read_header(mut input: impl Read) -> Option<[u8; 8]> {
        let mut header = [0; 8];
        input.read_exact(&mut header).ok()?;
        Some(header)
    }

    pub(super) fn read_request_body(
        mut input: impl Read,
        header: [u8; 8],
    ) -> Option<DesktopPasswordLogin> {
        if &header[..4] != MAGIC {
            return None;
        }
        let config_len = u16::from_be_bytes([header[4], header[5]]) as usize;
        let password_len = u16::from_be_bytes([header[6], header[7]]) as usize;
        if !(1..=MAX_CONFIG).contains(&config_len) || password_len > MAX_PASSWORD {
            return None;
        }
        // Zeroize even on early EOF and invalid JSON.
        let mut config = Zeroizing::new(vec![0; config_len]);
        input.read_exact(&mut config).ok()?;
        let data: Value = serde_json::from_slice(&config).ok()?;
        let fields = data.as_object()?;
        const ALLOWED: &[&str] = &[
            "host",
            "tcp",
            "udp",
            "spa",
            "gatekeeper",
            "executor",
            "identity_dir",
            "account",
        ];
        if fields.len() != ALLOWED.len() || !ALLOWED.iter().all(|key| fields.contains_key(*key)) {
            return None;
        }
        let text = |key| data.get(key)?.as_str();
        let port = |key| u16::try_from(data.get(key)?.as_u64()?).ok();
        let optional_port = |key| {
            if data.get(key)?.is_null() {
                Some(None)
            } else {
                port(key).map(Some)
            }
        };
        let pin = |key| {
            let value = text(key)?;
            let mut out = [0; 32];
            hex::decode_to_slice(value, &mut out).ok()?;
            Some(out)
        };
        let mut request = DesktopPasswordLogin {
            host: text("host")?.to_owned(),
            tcp_port: port("tcp")?,
            udp_port: optional_port("udp")?,
            spa_port: optional_port("spa")?,
            gatekeeper: pin("gatekeeper")?,
            executor: pin("executor")?,
            identity_dir: PathBuf::from(text("identity_dir")?),
            account: text("account")?.to_owned(),
            password: Zeroizing::new(vec![0; password_len]),
        };
        input.read_exact(&mut request.password).ok()?;
        Some(request)
    }

    fn announce(event: &str) -> io::Result<()> {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{event}")?;
        stdout.flush()
    }

    fn end_event(outcome: DesktopSessionEnd) -> &'static str {
        match outcome {
            DesktopSessionEnd::InvalidSettings => "invalid-settings",
            DesktopSessionEnd::IdentityUnavailable => "identity-unavailable",
            DesktopSessionEnd::ConnectionFailed => "connection-failed",
            DesktopSessionEnd::ProfileStoreUnavailable => "profile-store-unavailable",
            DesktopSessionEnd::AuthenticationFailed => "authentication-failed",
            DesktopSessionEnd::StoppedLocally => "stopped-locally",
            DesktopSessionEnd::SessionEnded => "session-ended",
        }
    }

    pub fn run() -> Result<(), &'static str> {
        if std::env::args_os().count() != 1 {
            return Err("invalid-settings");
        }
        // Before accepting a password, disallow core dumps and process memory
        // access by ordinary same-UID peers. This does not sandbox the helper.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err("worker-unavailable");
        }
        // Use an unbuffered File, not std::io::stdin's shared read buffer,
        // so password bytes enter only the explicitly erased read buffer.
        let mut input = File::open("/proc/self/fd/0").map_err(|_| "worker-unavailable")?;
        if !input
            .metadata()
            .map_err(|_| "worker-unavailable")?
            .file_type()
            .is_fifo()
        {
            return Err("invalid-settings");
        }
        let header = read_header(&mut input).ok_or("invalid-settings")?;
        if header == super::desktop_terminal_worker::HELLO
            || header == super::desktop_terminal_worker::CATALOG_HELLO
        {
            // Terminal mode is different from the legacy line protocol.
            // After its hello, all replies are binary, including failures.
            super::desktop_terminal_worker::run(
                input, header == super::desktop_terminal_worker::CATALOG_HELLO
            );
            return Ok(());
        }
        let request = read_request_body(&mut input, header).ok_or("invalid-settings")?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "worker-unavailable")?;
        let (stop_tx, stop_rx) = watch::channel(false);
        let on_broken_output = stop_tx.clone();
        let _reader = std::thread::Builder::new()
            .name("yrl-desktop-stop".into())
            .spawn(move || {
                // One byte or EOF irrevocably stops this one-shot helper.
                let _ = input.read_exact(&mut [0]);
                let _ = stop_tx.send(true);
            })
            .map_err(|_| "worker-unavailable")?;
        let end = runtime.block_on(request.run(stop_rx, || {
            if announce("authenticated").is_err() {
                let _ = on_broken_output.send(true);
            }
        }));
        let _ = announce(end_event(end));
        Ok(())
    }

    pub fn main() {
        // Never allow panic payloads, local file names or underlying errors
        // to become diagnostics from this credential-handling entry point.
        std::panic::set_hook(Box::new(|_| {}));
        if let Err(event) = run() {
            let _ = announce(event);
            std::process::exit(1);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn read_request(mut input: impl Read) -> Option<DesktopPasswordLogin> {
            let header = read_header(&mut input)?;
            read_request_body(input, header)
        }

        fn config() -> &'static [u8] {
            br#"{"host":"node.example","tcp":2222,"udp":null,"spa":2224,"gatekeeper":"0101010101010101010101010101010101010101010101010101010101010101","executor":"0202020202020202020202020202020202020202020202020202020202020202","identity_dir":"/fixture","account":"fixture"}"#
        }

        fn frame(data: &[u8], password: &[u8]) -> Vec<u8> {
            let mut out = MAGIC.to_vec();
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(&(password.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
            out.extend_from_slice(password);
            out
        }

        #[test]
        fn preserves_exact_password_bytes_and_stop_byte() {
            let mut framed = frame(config(), b"test\x00\n");
            framed.push(b'X');
            let mut input = framed.as_slice();
            let request = read_request(&mut input).unwrap();
            assert!(request.password.as_slice() == b"test\x00\n");
            assert_eq!(request.gatekeeper, [1; 32]);
            assert_eq!(request.executor, [2; 32]);
            assert_eq!(request.udp_port, None);
            assert_eq!(request.spa_port, Some(2224));
            assert_eq!(input, b"X");
        }

        #[test]
        fn rejects_oversized_and_truncated_frames() {
            let framed = frame(config(), b"test");
            for n in 0..framed.len() {
                assert!(read_request(&framed[..n]).is_none());
            }
            assert!(read_request(frame(&vec![0; MAX_CONFIG + 1], b"").as_slice()).is_none());
            assert!(read_request(frame(config(), &vec![0; MAX_PASSWORD + 1]).as_slice()).is_none());
        }

        #[test]
        fn rejects_wrong_schema_and_version() {
            let mut framed = frame(config(), b"test");
            framed[3] = b'Z';
            assert!(read_request(framed.as_slice()).is_none());
            let mut data: Value = serde_json::from_slice(config()).unwrap();
            data["udp"] = Value::String("2222".into());
            assert!(read_request(frame(data.to_string().as_bytes(), b"test").as_slice()).is_none());
            let mut data: Value = serde_json::from_slice(config()).unwrap();
            data["password"] = Value::String("unexpected".into());
            assert!(read_request(frame(data.to_string().as_bytes(), b"test").as_slice()).is_none());
        }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1);
}
