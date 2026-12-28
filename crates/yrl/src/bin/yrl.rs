//! yrl keygen <dir> | yrl ping <dir> <host:port> <server-public-hex> <login> | yrl exec <dir> <host:port> <server-public-hex> <login> -- <program> [args…]
use std::path::PathBuf;
use std::time::Duration;
use yrl::{client::Client, keys};

#[cfg(target_os = "linux")]
fn prepare_cli_download(target: &std::path::Path) -> anyhow::Result<yrl::desktop_save::DesktopSave> {
    use std::io::ErrorKind;
    let name = target.file_name().ok_or_else(|| anyhow::anyhow!("expected a local file name"))?;
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let destination = parent.canonicalize()?.join(name);
    match destination.symlink_metadata() {
        Ok(_) => anyhow::bail!("destination already exists; choose a different name"),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    // This guard pins the destination directory and publishes atomically,
    // so the preflight check cannot authorize overwriting a late arrival.
    Ok(yrl::desktop_save::DesktopSave::new(&destination)?)
}

#[cfg(target_os = "linux")]
async fn cli_download(
    client: &Client, remote: &[u8], target: &std::path::Path, handle_interrupt: bool,
) -> anyhow::Result<yrl::client::Transfer> {
    use yrl::client::TransferControl;
    use yrl::desktop_save::Publication;
    let save = prepare_cli_download(target)?;
    let control = TransferControl::new(None);
    let result = {
        let transfer = client.get_file_controlled(
            remote, save.payload(), Duration::from_secs(3600), &control,
        );
        tokio::pin!(transfer);
        if handle_interrupt {
            // Keep polling after cancellation so FILE_ABORT can be sent and the
            // downloader has stopped using the staging directory before it drops.
            tokio::select! {
                biased;
                interrupt = tokio::signal::ctrl_c() => {
                    control.cancel();
                    let _ = (&mut transfer).await;
                    interrupt?;
                    anyhow::bail!("download cancelled");
                }
                result = &mut transfer => result?,
            }
        } else {
            (&mut transfer).await?
        }
    };
    if save.publish_verified(|| control.cancelled())? == Publication::DirectorySyncUnconfirmed {
        eprintln!("warning: file saved, but directory persistence could not be confirmed");
    }
    Ok(result)
}

#[cfg(not(target_os = "linux"))]
async fn cli_download(
    _: &Client, _: &[u8], _: &std::path::Path, _: bool,
) -> anyhow::Result<yrl::client::Transfer> {
    anyhow::bail!("safe CLI download is not supported on this platform")
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let r = run(&a).await;
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run(a: &[String]) -> anyhow::Result<()> {
    // `--relay host:port` anywhere: reach a server that is only connected to that relay
    let mut owned: Vec<String> = a.to_vec();
    if let Some(i) = owned.iter().position(|x| x == "--relay") {
        if let Some(r) = owned.get(i + 1).cloned() {
            std::env::set_var("YRL_RELAY", r);
            owned.drain(i..=i + 1);
        }
    }
    if let Some(i) = owned.iter().position(|x| x == "--knock") {
        if let Some(k) = owned.get(i + 1).cloned() {
            std::env::set_var("YRL_KNOCK", k);
            owned.drain(i..=i + 1);
        }
    }
    if let Some(i) = owned.iter().position(|x| x == "--udp") {
        if let Some(u) = owned.get(i + 1).cloned() {
            std::env::set_var("YRL_UDP", u);
            owned.drain(i..=i + 1);
        }
    }
    if let Some(i) = owned.iter().position(|x| x == "--executor") {
        if let Some(k) = owned.get(i + 1).cloned() {
            std::env::set_var("YRL_EXECUTOR_KEY", k);
            owned.drain(i..=i + 1);
        }
    }
    let a = &owned[..];
    match a.get(1).map(String::as_str) {
        Some("build-capabilities") => println!("{}", yrl::build_capabilities::json(yrl::build_capabilities::ComponentRole::Client)),
        Some("keygen") => {
            let k = keys::init(&PathBuf::from(&a[2]))?;
            println!("client public key (authorize it on the server): {}", hex::encode(&k.public));
        }
        #[cfg(feature = "fido2")]
        Some("fido-list") => {
            for (path,product) in yrl::fido::list_devices(16)? {println!("{path}\t{product}");}
        }
        #[cfg(feature = "fido2")]
        Some("fido-register-file") if a.len()==8 => {
            // yrl fido-register-file <key-dir> <account> <device-path> <label> <output> <uv|required|optional>
            let me=keys::load(&PathBuf::from(&a[2]))?;let mut policy=yrl::fido::Policy::from_env()?;policy.user_verification=match a[7].as_str(){"required"=>true,"optional"=>false,_=>anyhow::bail!("UV policy must be required or optional")};
            let pin=if policy.user_verification{Some(zeroize::Zeroizing::new(String::from_utf8(yrl::prompt::read_password("FIDO2 PIN: ")?)?))}else{None};
            let id=yrl::fido::create_registration_artifact(&PathBuf::from(&a[6]),&a[4],&policy,&a[3],&me.public,&a[5],pin.as_ref())?;println!("credential id: {}",hex::encode(id));
        }
        Some("ping") => {
            let c = connect(a).await?;
            let t = std::time::Instant::now();
            let result = c.ping(b"yrl", Duration::from_secs(5)).await;
            let elapsed = t.elapsed();
            c.close().await;
            result?;
            println!("pong in {elapsed:?}");
        }
        #[cfg(feature = "opaque-rfc9807")]
        Some("opaque-register") => {
            // Authenticate with the existing method once, then install an OPAQUE
            // record without sending the newly entered password to the server.
            let c = connect(a).await?;
            let pw = zeroize::Zeroizing::new(yrl::prompt::read_password(&format!("new OPAQUE password for {}: ", a[5]))?);
            c.register_opaque(&a[5], &pw, Duration::from_secs(30)).await?;
            println!("OPAQUE registration committed; set YRL_AUTH_OPAQUE=1 for subsequent logins");
        }
        Some("put") | Some("get") => {
            let up = a[1] == "put";
            let (from, to) = (a.get(6).ok_or_else(|| anyhow::anyhow!("need two paths"))?, a.get(7).ok_or_else(|| anyhow::anyhow!("need two paths"))?);
            let mode = if up {
                std::fs::metadata(from).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) as u16 & 0o777)?
            } else {
                0
            };
            let c = connect(a).await?;
            let t = std::time::Instant::now();
            let result = if up {
                c.put_file(std::path::Path::new(from), to.as_bytes(), mode, Duration::from_secs(3600)).await
            } else {
                cli_download(&c, from.as_bytes(), std::path::Path::new(to), true).await
            };
            let secs = t.elapsed().as_secs_f64().max(0.001);
            c.close().await;
            let r = result?;
            eprintln!("{} bytes in {secs:.1} s ({:.1} MiB/s){}", r.bytes, r.bytes as f64 / 1048576.0 / secs, if r.resumed_from > 0 { format!(", continued from byte {}", r.resumed_from) } else { String::new() });
        }
        Some("forward") | Some("socks") => {
            // yrl forward <dir> <addr> <srv> <login> <local-port> <host> <port>   |   yrl socks <dir> <addr> <srv> <login> <local-port>
            let local: u16 = a.get(6).ok_or_else(|| anyhow::anyhow!("need a local port"))?.parse()?;
            let c = std::sync::Arc::new(connect(a).await?);
            let l = tokio::net::TcpListener::bind(("127.0.0.1", local)).await?; // never beyond this machine: the proxy has no password
            eprintln!("listening on 127.0.0.1:{local} (Ctrl-C to stop)");
            if a[1] == "forward" {
                let host = a.get(7).ok_or_else(|| anyhow::anyhow!("need a host and a port"))?.clone();
                let port: u16 = a.get(8).ok_or_else(|| anyhow::anyhow!("need a host and a port"))?.parse()?;
                yrl::client_tun::forward_local(c, l, host, port).await;
            } else {
                yrl::client_tun::socks5(c, l).await;
            }
        }
        Some("visual") => {
            let c = std::sync::Arc::new(connect(a).await?);
            visual(c).await?;
        }
        Some("elevate") => {
            // The positional pin selects the step-up authority. ROOT also
            // needs the independent Executor pin for the login channel.
            use yrl::stepup::{Level, Op};
            let level = match a.get(6).map(String::as_str) {
                Some("sudo") => Level::Sudo,
                Some("root") => Level::Root,
                _ => anyhow::bail!("level: sudo or root"),
            };
            let authority_key = a.get(7).ok_or_else(|| anyhow::anyhow!("need the step-up authority key"))?;
            let authority_public = hex::decode(authority_key)?;
            if std::env::var_os("YRL_EXECUTOR_KEY").is_none() {
                if level == Level::Root {
                    anyhow::bail!("ROOT step-up requires --executor for login and a separate Broker public key for approval");
                }
                std::env::set_var("YRL_EXECUTOR_KEY", authority_key);
            }
            let arg = a.get(9).cloned().unwrap_or_default();
            let op = match a.get(8).map(String::as_str) {
                Some("test") => Op::TestPrivileged(arg),
                Some("restart") => Op::RestartService(arg),
                _ => anyhow::bail!("operation: test | restart <service>"),
            };
            let c = connect(a).await?;
            #[cfg(feature="fido2")]
            if let Some(device)=std::env::var_os("YRL_FIDO2_DEVICE") {
                let policy=yrl::fido::Policy::from_env()?;let pin=if policy.user_verification{Some(zeroize::Zeroizing::new(String::from_utf8(yrl::prompt::read_password("FIDO2 PIN: ")?)?))}else{None};
                println!("{}",c.elevate_fido(level,&op,&device.to_string_lossy(),pin,Duration::from_secs(60)).await?);return Ok(())
            }
            let phrase = zeroize::Zeroizing::new(yrl::prompt::read_password(&format!("{} phrase: ", level.right()))?);
            let result = c.elevate(level, &op, &phrase, &authority_public, Duration::from_secs(30)).await;
            c.close().await;
            println!("{}", result?);
        }
        Some("enroll") => {
            // yrl enroll <dir> <addr> <srv-key> <name>: add THIS device (its key is in <dir>) to a server whose owner has opened a window
            let me = keys::load(&PathBuf::from(&a[2]))?;
            let server = hex::decode(&a[4])?;
            let label = a.get(5).ok_or_else(|| anyhow::anyhow!("need a name for this device"))?;
            let relay = std::env::var("YRL_RELAY").ok();
            let opts = yrl::client::ClientOptions { relay, ..Default::default() };
            let c = Client::connect_opts(&a[3], &me, &server, opts).await?;
            eprintln!("The fingerprint of this device is {}. The owner must see the same one.", yrl::enroll::fingerprint(&me.public));
            let code = String::from_utf8_lossy(&yrl::prompt::read_password("enrolment code: ")?).trim().to_string();
            c.enroll(&code, label, Duration::from_secs(330)).await?;
            println!("this device was added; now log in as usual");
        }
        Some("shell") => {
            let c = connect(a).await?;
            let result = shell(&c).await;
            c.close().await;
            std::process::exit(result?);
        }
        Some("exec") => {
            let c = connect(a).await?;
            let Some(sep) = a.iter().position(|x| x == "--") else {
                c.close().await;
                anyhow::bail!("put -- before the program");
            };
            let argv: Vec<&[u8]> = a[sep + 1..].iter().map(|s| s.as_bytes()).collect();
            let result = c.exec(&argv, 60_000, Duration::from_secs(70)).await;
            c.close().await;
            let r = result?;
            use std::io::Write;
            std::io::stdout().write_all(&r.stdout)?;
            std::io::stderr().write_all(&r.stderr)?;
            if let Some((code, text)) = r.error {
                eprintln!("server error {code}: {text}");
            }
            std::process::exit(r.code);
        }
        _ => anyhow::bail!("usage: yrl keygen <dir> | enroll <dir> <addr> <srv-key> <name> | elevate <..> <sudo|root> <executor-key> <test|restart> [arg] | visual <..> | forward <..> <local-port> <host> <port> | socks <..> <local-port> | put|get <dir> <host:port> <server-public-hex> <login> <from> <to> | shell <dir> <host:port> <server-public-hex> <login> | ping <dir> <host:port> <server-public-hex> <login> | exec <dir> <host:port> <server-public-hex> <login> -- <program> [args…]; add --executor <executor-public-hex> to every login command"),
    }
    Ok(())
}

async fn connect(a: &[String]) -> anyhow::Result<Client> {
    // <dir> <host:port> <server-public-hex> <login> are at 2..=5 for every command that logs in
    if a.len() < 6 {
        anyhow::bail!("this command needs: <dir> <host:port> <server-public-hex> <login> (the login is the account name on the server)");
    }
    let method = authentication_method(
        std::env::var_os("YRL_AUTH_OPAQUE").is_some(),
        std::env::var_os("YRL_FIDO2_DEVICE").is_some(),
    )?;
    if method == AuthenticationMethod::Fido2 {
        anyhow::ensure!(!std::env::var_os("YRL_FIDO2_DEVICE").expect("validated FIDO2 selection").is_empty(), "YRL_FIDO2_DEVICE must name a device");
    }
    let me = keys::load(&PathBuf::from(&a[2]))?;
    let server = hex::decode(&a[4])?;
    let executor_public = hex::decode(std::env::var("YRL_EXECUTOR_KEY").map_err(|_| anyhow::anyhow!("missing pinned Executor key: pass --executor <executor-public-hex>"))?)?;
    let relay = std::env::var("YRL_RELAY").ok();
    let knock = std::env::var("YRL_KNOCK").ok().map(|udp| yrl::client::Knock { udp, settle: Duration::from_millis(300) });
    let opts = yrl::client::ClientOptions { executor_public: Some(executor_public), crypto_profile_store: Some(PathBuf::from(&a[2]).join("crypto-profiles")), connect_timeout: Duration::from_secs(if relay.is_some() || knock.is_some() { 15 } else { 5 }), relay, knock, udp: std::env::var("YRL_UDP").ok(), ..Default::default() };
    let c = Client::connect_opts(&a[3], &me, &server, opts).await?;
    #[cfg(feature = "fido2")]
    if method == AuthenticationMethod::Fido2 {
        let device = std::env::var_os("YRL_FIDO2_DEVICE").expect("validated FIDO2 selection");
        let policy = yrl::fido::Policy::from_env()?;
        let pin = if policy.user_verification {
            Some(zeroize::Zeroizing::new(String::from_utf8(
                yrl::prompt::read_password("FIDO2 PIN: ")?,
            )?))
        } else {
            None
        };
        c.login_fido(
            &a[5],
            &device.to_string_lossy(),
            pin,
            Duration::from_secs(60),
        )
        .await?;
        return Ok(c);
    }
    let pw = zeroize::Zeroizing::new(yrl::prompt::read_password(&format!(
        "password for {}: ",
        a[5]
    ))?);
    #[cfg(feature = "opaque-rfc9807")]
    if method == AuthenticationMethod::Opaque {
        c.login_opaque(&a[5], &pw, Duration::from_secs(30)).await?;
    } else {
        c.login(&a[5], &pw, Duration::from_secs(10)).await?;
    }
    #[cfg(not(feature = "opaque-rfc9807"))]
    c.login(&a[5], &pw, Duration::from_secs(10)).await?;
    Ok(c)
}

#[derive(Debug, PartialEq, Eq)]
enum AuthenticationMethod { Password, Opaque, Fido2 }

fn authentication_method(opaque: bool, fido: bool) -> anyhow::Result<AuthenticationMethod> {
    anyhow::ensure!(!(opaque && fido), "YRL_AUTH_OPAQUE and YRL_FIDO2_DEVICE conflict");
    if opaque {
        anyhow::ensure!(cfg!(feature = "opaque-rfc9807"), "OPAQUE requested but this client lacks opaque-rfc9807");
        return Ok(AuthenticationMethod::Opaque);
    }
    if fido {
        anyhow::ensure!(cfg!(feature = "fido2"), "FIDO2 requested but this client lacks fido2");
        return Ok(AuthenticationMethod::Fido2);
    }
    Ok(AuthenticationMethod::Password)
}

#[cfg(test)]
mod auth_selection_tests {
    use super::*;

    #[test]
    fn default_is_password() {
        assert_eq!(authentication_method(false, false).unwrap(), AuthenticationMethod::Password);
    }

    #[test]
    fn conflicting_methods_fail() {
        assert!(authentication_method(true, true).unwrap_err().to_string().contains("conflict"));
    }

    #[test]
    fn requested_method_requires_its_feature() {
        for (requested, feature) in [((true, false), cfg!(feature = "opaque-rfc9807")), ((false, true), cfg!(feature = "fido2"))] {
            assert_eq!(authentication_method(requested.0, requested.1).is_ok(), feature);
        }
    }
}

/// puts the local terminal into raw mode and gives it back on every way out
struct Raw(Option<libc::termios>);
impl Raw {
    fn enter() -> Raw {
        unsafe {
            if libc::isatty(0) == 0 {
                return Raw(None);
            }
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) != 0 {
                return Raw(None);
            }
            let saved = t;
            libc::cfmakeraw(&mut t);
            libc::tcsetattr(0, libc::TCSANOW, &t);
            Raw(Some(saved))
        }
    }
}
impl Drop for Raw {
    fn drop(&mut self) {
        if let Some(t) = &self.0 {
            unsafe { libc::tcsetattr(0, libc::TCSANOW, t) };
        }
    }
}

fn window_size() -> (u16, u16) {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut ws) } == 0 && ws.ws_row > 0 && ws.ws_col > 0 {
        (ws.ws_row.min(1000), ws.ws_col.min(1000))
    } else {
        (24, 80)
    }
}

async fn shell(c: &Client) -> anyhow::Result<i32> {
    use tokio::io::AsyncWriteExt;
    use yrl::client::PtyEvent;
    let (rows, cols) = window_size();
    let term = std::env::var("TERM").unwrap_or_else(|_| "xterm".into());
    let mut pty = c.pty_open(rows, cols, &term).await?;
    let _raw = Raw::enter();
    let mut winch = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())?;
    // std's stdin, not tokio's: whatever followed the password line is already in std's buffer (a pipe), and it belongs to the shell
    let (key_tx, mut keys) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
    std::thread::spawn(move || {
        use std::io::Read;
        let mut b = vec![0u8; 8192];
        while let Ok(n) = std::io::stdin().lock().read(&mut b) {
            if n == 0 || key_tx.blocking_send(b[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut stdout = tokio::io::stdout();
    let mut stdin_open = true;
    loop {
        tokio::select! {
            k = keys.recv(), if stdin_open => match k {
                None => { stdin_open = false; pty.write(&[4]).await?; } // end of input = Ctrl-D, as at a terminal
                Some(b) => pty.write(&b).await?,
            },
            _ = winch.recv() => { let (r, c) = window_size(); pty.resize(r, c).await?; }
            ev = pty.next() => match ev {
                PtyEvent::Output(b) => { stdout.write_all(&b).await?; stdout.flush().await?; }
                PtyEvent::Exit(code) => return Ok(code),
                PtyEvent::Error(code, text) => { drop(_raw); anyhow::bail!("server error {code}: {text}") }
                PtyEvent::Closed => { drop(_raw); anyhow::bail!("the link closed") }
                PtyEvent::SessionLost => { drop(_raw); anyhow::bail!("SESSION_LOST") }
            },
        }
    }
}

enum Done {
    Listing(Vec<u8>, Vec<yrl::fsops::DirEntry>),
    Note(String),
    Fail(String),
    Reload,
}

fn paint(app: &yrl::visual::App, out: &mut impl std::io::Write) -> std::io::Result<()> {
    use yrl::visual::Style::*;
    let mut s = String::new();
    for (i, l) in app.render().iter().enumerate() {
        let sgr = match l.style {
            Header => "1;37;44",
            Titles => "1;4",
            Normal => "0",
            Dir => "1;34",
            Selected => "7",
            Status => "0;32",
            Error => "1;31",
            Bar => "30;47",
            Prompt => "1;33",
        };
        s.push_str(&format!("\x1b[{};1H\x1b[{sgr}m{}\x1b[0m", i + 1, l.text)); // the text holds no control characters: see visual::sanitize
    }
    out.write_all(s.as_bytes())?;
    out.flush()
}

async fn visual(c: std::sync::Arc<Client>) -> anyhow::Result<()> {
    use yrl::visual::{App, Cmd, Input, InputParser};
    let wait = Duration::from_secs(60);
    let (rows, cols) = window_size();
    let start = c.fs_real(b".", wait).await?;
    let local_dir = std::env::current_dir()?;
    let mut app = App::new(start.clone(), rows, cols, local_dir.clone());
    let first = c.fs_list(&start, wait).await?;
    app.set_listing(start, first);
    let (key_tx, mut keys) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
    std::thread::spawn(move || {
        use std::io::Read;
        let mut b = vec![0u8; 4096];
        while let Ok(n) = std::io::stdin().lock().read(&mut b) {
            if n == 0 || key_tx.blocking_send(b[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let _raw = Raw::enter();
    struct Screen;
    impl Drop for Screen {
        fn drop(&mut self) {
            print!("\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1006l\x1b[?1000l\x1b[?1049l");
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }
    }
    print!("\x1b[?1049h\x1b[?1000h\x1b[?1006h\x1b[?7l\x1b[?25l\x1b[2J");
    let _screen = Screen;
    let mut winch = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())?;
    let (done_tx, mut done) = tokio::sync::mpsc::channel::<Done>(64);
    let mut parser = InputParser::default();
    let mut out = std::io::stdout();
    paint(&app, &mut out)?;
    let mut quit = false;
    while !quit {
        let mut inputs: Vec<Input> = vec![];
        tokio::select! {
            b = tokio::time::timeout(Duration::from_millis(60), keys.recv()) => match b {
                Ok(Some(b)) => inputs = parser.feed(&b),
                Ok(None) => break,
                Err(_) => inputs.extend(parser.flush_pending()),
            },
            _ = winch.recv() => { let (r, c) = window_size(); inputs.push(Input::Resize(r, c)); }
            d = done.recv() => {
                match d {
                    Some(Done::Listing(p, e)) => app.set_listing(p, e),
                    Some(Done::Note(m)) => app.note(&m),
                    Some(Done::Fail(m)) => app.error(&m),
                    Some(Done::Reload) => inputs.push(Input::Key(yrl::visual::Key::Char('R'))),
                    None => break,
                }
            }
        }
        let mut cmds = vec![];
        for i in inputs {
            cmds.extend(app.handle(i, std::time::Instant::now()));
        }
        for cmd in cmds {
            let (c, tx, dir) = (c.clone(), done_tx.clone(), local_dir.clone());
            match &cmd {
                Cmd::Quit => {
                    quit = true;
                    continue;
                }
                _ => {}
            }
            tokio::spawn(async move {
                let r: anyhow::Result<Done> = async {
                    Ok(match cmd {
                        Cmd::List(p) => {
                            let real = c.fs_real(&p, wait).await?;
                            let entries = c.fs_list(&real, wait).await?;
                            Done::Listing(real, entries)
                        }
                        Cmd::Download { remote, local } => {
                            // only into the folder we started in, and never over a file that is there
                            if local.parent() != Some(dir.as_path()) || local.file_name().is_none() {
                                anyhow::bail!("refusing to write outside the current folder");
                            }
                            if local.symlink_metadata().is_ok() {
                                anyhow::bail!("{} already exists here; move it first", local.display());
                            }
                            let t = cli_download(&c, &remote, &local, false).await?;
                            Done::Note(format!("downloaded {} ({} bytes)", local.display(), t.bytes + t.resumed_from))
                        }
                        Cmd::Upload { local, remote } => {
                            let mode = std::fs::metadata(&local).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) as u16 & 0o777)?;
                            c.put_file(&local, &remote, mode, Duration::from_secs(3600)).await?;
                            let _ = tx.send(Done::Note("uploaded".into())).await;
                            Done::Reload
                        }
                        Cmd::Mkdir(p) => {
                            c.fs_mkdir(&p, 0o755, wait).await?;
                            Done::Reload
                        }
                        Cmd::Remove(p) => {
                            c.fs_remove(&p, wait).await?;
                            Done::Reload
                        }
                        Cmd::Rename { from, to } => {
                            c.fs_rename(&from, &to, wait).await?;
                            Done::Reload
                        }
                        Cmd::Quit => Done::Note(String::new()),
                    })
                }
                .await;
                let _ = tx.send(r.unwrap_or_else(|e| Done::Fail(e.to_string()))).await;
            });
        }
        paint(&app, &mut out)?;
    }
    c.close().await;
    Ok(())
}


#[cfg(all(test, target_os = "linux"))]
mod cli_safe_download_tests {
    use super::*;
    use std::fs;
    use std::io::ErrorKind;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn preflight_preserves_existing_file_and_legacy_partial() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("existing");
        let partial = d.path().join("existing.yrl-part");
        fs::write(&target, b"keep existing").unwrap();
        fs::write(&partial, b"keep legacy partial").unwrap();
        let inode = fs::metadata(&target).unwrap().ino();
        assert!(prepare_cli_download(&target).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"keep existing");
        assert_eq!(fs::metadata(&target).unwrap().ino(), inode);
        assert_eq!(fs::read(&partial).unwrap(), b"keep legacy partial");
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 2);
    }

    #[test]
    fn late_collision_and_cancellation_leave_no_staging_files() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("Файл.txt");
        let stage = prepare_cli_download(&target).unwrap();
        fs::write(stage.payload(), b"new bytes").unwrap();
        fs::write(&target, b"late arrival").unwrap();
        let inode = fs::metadata(&target).unwrap().ino();
        assert_eq!(stage.publish_verified(|| false).unwrap_err().kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), b"late arrival");
        assert_eq!(fs::metadata(&target).unwrap().ino(), inode);
        let cancelled = d.path().join("cancelled");
        let stage = prepare_cli_download(&cancelled).unwrap();
        fs::write(stage.payload(), b"partial bytes").unwrap();
        assert_eq!(stage.publish_verified(|| true).unwrap_err().kind(), ErrorKind::Interrupted);
        assert!(!cancelled.exists());
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
    }

    #[test]
    fn publishes_to_new_name_and_preserves_a_dangling_symlink() {
        let d = tempfile::tempdir().unwrap();
        let link = d.path().join("link");
        std::os::unix::fs::symlink("missing", &link).unwrap();
        assert!(prepare_cli_download(&link).is_err());
        assert_eq!(fs::read_link(link).unwrap(), std::path::Path::new("missing"));
        let target = d.path().join("new");
        let stage = prepare_cli_download(&target).unwrap();
        fs::write(stage.payload(), b"exact bytes").unwrap();
        assert_eq!(stage.publish_verified(|| false).unwrap(), yrl::desktop_save::Publication::Durable);
        assert_eq!(fs::read(target).unwrap(), b"exact bytes");
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 2);
    }
}
