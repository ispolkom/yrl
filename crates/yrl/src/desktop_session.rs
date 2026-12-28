//! Frontend-neutral lifetime for one password-login attempt. No protocol changes.
use std::{future::Future, net::IpAddr, path::PathBuf, sync::Arc, time::Duration};

use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::{
    client::{Client, ClientOptions, Knock, LocalProfileStoreFailure},
    keys, wire,
};

/// Explicit user-selected settings. Deliberately not Debug or serializable.
pub struct DesktopPasswordLogin {
    pub host: String,
    pub tcp_port: u16,
    pub udp_port: Option<u16>,
    pub spa_port: Option<u16>,
    pub gatekeeper: [u8; 32],
    pub executor: [u8; 32],
    pub identity_dir: PathBuf,
    pub account: String,
    pub password: Zeroizing<Vec<u8>>,
}

/// Fixed outcomes suitable for a UI; never include underlying errors or inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DesktopSessionEnd {
    InvalidSettings,
    IdentityUnavailable,
    ConnectionFailed,
    ProfileStoreUnavailable,
    AuthenticationFailed,
    StoppedLocally,
    SessionEnded,
}

impl DesktopPasswordLogin {
    /// Runs on the session worker, never on a UI thread. A signalled stop
    /// or loss of the owner (sender dropped) stops the attempt. Returning
    /// indicates local disposal only, not a confirmed server-side CLOSE.
    pub async fn run(
        self,
        stop: watch::Receiver<bool>,
        authenticated: impl FnOnce(),
    ) -> DesktopSessionEnd {
        self.run_with_authenticated_task(stop, |_| async {
            authenticated();
            std::future::pending::<()>().await;
        })
        .await
    }

    /// Drive one frontend-owned task on the exact client that completed LOGIN
    /// and SESSION. No task is polled on failed authentication. Stop or a
    /// closed client cancels the task, then this owner closes the connection.
    /// The task must be cancellation-safe and must not detach work or retain
    /// the client beyond its own lifetime.
    pub async fn run_with_authenticated_task<F, T>(
        self,
        stop: watch::Receiver<bool>,
        authenticated_task: F,
    ) -> DesktopSessionEnd
    where
        F: FnOnce(Arc<Client>) -> T,
        T: Future<Output = ()>,
    {
        self.run_authenticated(stop, |client, mut stop| async move {
            drive_authenticated(&mut stop, client.wait_for_local_close(), async {
                authenticated_task(Arc::clone(&client)).await
            })
            .await
        })
        .await
    }

    /// Like the ordinary mode, but a started task gets a shutdown notification
    /// and is awaited before the client closes. Use for operations that own I/O
    /// or staging which must outlive a cancellation request.
    ///
    /// The task must check shutdown before starting new work, cancel and await
    /// all active work when notified, and suppress new user-facing outcomes as
    /// appropriate. There is deliberately no in-process timeout that drops it:
    /// the separate frontend may stop a broken helper process with its own deadline.
    pub async fn run_with_draining_task<F, T>(
        self,
        stop: watch::Receiver<bool>,
        authenticated_task: F,
    ) -> DesktopSessionEnd
    where
        F: FnOnce(Arc<Client>, watch::Receiver<Option<DesktopSessionEnd>>) -> T,
        T: Future<Output = ()>,
    {
        self.run_authenticated(stop, |client, mut stop| async move {
            drive_draining(&mut stop, client.wait_for_local_close(), |shutdown| async {
                authenticated_task(Arc::clone(&client), shutdown).await
            })
            .await
        })
        .await
    }

    async fn run_authenticated<F, T>(
        self,
        mut stop: watch::Receiver<bool>,
        run: F,
    ) -> DesktopSessionEnd
    where
        F: FnOnce(Arc<Client>, watch::Receiver<bool>) -> T,
        T: Future<Output = DesktopSessionEnd>,
    {
        use DesktopSessionEnd::*;
        let Self {
            host,
            tcp_port,
            udp_port,
            spa_port,
            gatekeeper,
            executor,
            identity_dir,
            account,
            password,
        } = self;

        if should_stop(&stop) {
            return StoppedLocally;
        }
        let Some(host) = endpoint_host(&host) else {
            return InvalidSettings;
        };
        if !identity_dir.is_absolute()
            || tcp_port == 0
            || udp_port == Some(0)
            || spa_port == Some(0)
            || account.is_empty()
            || account.len() > wire::MAX_LOGIN
            || password.len() > wire::MAX_PASSWORD
        {
            return InvalidSettings;
        }

        let Ok(identity) = keys::load(&identity_dir) else {
            return IdentityUnavailable;
        };
        let address = format!("{host}:{tcp_port}");
        let options = ClientOptions {
            executor_public: Some(executor.to_vec()),
            crypto_profile_store: Some(identity_dir.join("crypto-profiles")),
            connect_timeout: Duration::from_secs(if spa_port.is_some() { 15 } else { 5 }),
            udp: udp_port.map(|port| format!("{host}:{port}")),
            knock: spa_port.map(|port| Knock {
                udp: format!("{host}:{port}"),
                settle: Duration::from_millis(300),
            }),
            ..ClientOptions::default()
        };
        let client = tokio::select! {
            biased;
            () = stop_requested(&mut stop) => return StoppedLocally,
            connected = Client::connect_opts(&address, &identity, &gatekeeper, options) => {
                match connected {
                    Ok(client) => client,
                    Err(error) if error.is::<LocalProfileStoreFailure>() => return ProfileStoreUnavailable,
                    Err(_) => return ConnectionFailed,
                }
            }
        };
        drop(identity);

        let outcome = tokio::select! {
            biased;
            () = stop_requested(&mut stop) => Some(StoppedLocally),
            result = tokio::time::timeout(
                Duration::from_secs(22), client.login(&account, &password, Duration::from_secs(10))
            ) => {
                if matches!(result, Ok(Ok(_))) { None } else { Some(AuthenticationFailed) }
            }
        };
        drop(password);
        let outcome = if let Some(outcome) = outcome {
            outcome
        } else if should_stop(&stop) {
            StoppedLocally
        } else {
            // The one task shares the authenticated client, never a new login.
            // Frontends must still disregard queued notices from prior attempts.
            let client = Arc::new(client);
            let end = run(Arc::clone(&client), stop).await;
            client.close().await;
            return end;
        };
        client.close().await;
        outcome
    }
}

async fn drive_authenticated(
    stop: &mut watch::Receiver<bool>,
    disconnected: impl Future<Output = ()>,
    task: impl Future<Output = ()>,
) -> DesktopSessionEnd {
    tokio::select! {
        biased;
        () = stop_requested(stop) => DesktopSessionEnd::StoppedLocally,
        () = disconnected => DesktopSessionEnd::SessionEnded,
        () = task => DesktopSessionEnd::StoppedLocally,
    }
}

async fn drive_draining<F, T>(
    stop: &mut watch::Receiver<bool>,
    disconnected: impl Future<Output = ()>,
    task: F,
) -> DesktopSessionEnd
where
    F: FnOnce(watch::Receiver<Option<DesktopSessionEnd>>) -> T,
    T: Future<Output = ()>,
{
    let (signal, reason) = watch::channel(None);
    let task = async { task(reason).await };
    tokio::pin!(task);
    let mut started = false;
    let end = tokio::select! {
        biased;
        () = stop_requested(stop) => DesktopSessionEnd::StoppedLocally,
        () = disconnected => DesktopSessionEnd::SessionEnded,
        () = std::future::poll_fn(|context| {
            started = true;
            task.as_mut().poll(context)
        }) => return DesktopSessionEnd::StoppedLocally,
    };
    if started {
        signal.send_replace(Some(end));
        task.await;
    }
    end
}

fn endpoint_host(host: &str) -> Option<String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(match ip {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => format!("[{ip}]"),
        });
    }
    let labels = host.strip_suffix('.').unwrap_or(host);
    if labels.len() <= 253
        && !labels
            .split('.')
            .all(|label| label.bytes().all(|b| b.is_ascii_digit()))
        && labels.split('.').all(|label| {
            let bytes = label.as_bytes();
            (1..=63).contains(&bytes.len())
                && bytes[0].is_ascii_alphanumeric()
                && bytes[bytes.len() - 1].is_ascii_alphanumeric()
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        })
    {
        Some(host.to_owned())
    } else {
        None
    }
}

fn should_stop(stop: &watch::Receiver<bool>) -> bool {
    let requested = *stop.borrow();
    requested || stop.has_changed().is_err()
}

async fn stop_requested(stop: &mut watch::Receiver<bool>) {
    while !should_stop(stop) {
        if stop.changed().await.is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(dir: PathBuf) -> DesktopPasswordLogin {
        DesktopPasswordLogin {
            host: "invalid.example".into(),
            tcp_port: 2222,
            udp_port: None,
            spa_port: None,
            gatekeeper: [1; 32],
            executor: [2; 32],
            identity_dir: dir,
            account: "fixture".into(),
            password: Zeroizing::new(b"synthetic".to_vec()),
        }
    }

    #[tokio::test]
    async fn cancellation_wins_before_settings_or_identity() {
        let (owner, stop) = watch::channel(true);
        assert_eq!(
            settings("not-absolute".into())
                .run(stop, || panic!("must not authenticate"))
                .await,
            DesktopSessionEnd::StoppedLocally
        );
        drop(owner);
        let (owner, stop) = watch::channel(false);
        drop(owner);
        assert_eq!(
            settings("not-absolute".into())
                .run(stop, || panic!("must not authenticate"))
                .await,
            DesktopSessionEnd::StoppedLocally
        );
    }

    #[tokio::test]
    async fn input_and_missing_identity_fail_before_network() {
        let (_owner, stop) = watch::channel(false);
        let tmp = tempfile::tempdir().unwrap();
        let mut malformed = settings(tmp.path().join("missing"));
        malformed.spa_port = Some(0);
        let never = || panic!("must not authenticate");
        assert_eq!(
            malformed.run(stop.clone(), never).await,
            DesktopSessionEnd::InvalidSettings
        );
        assert_eq!(
            settings(tmp.path().join("missing")).run(stop, never).await,
            DesktopSessionEnd::IdentityUnavailable
        );
    }

    #[tokio::test]
    async fn damaged_local_profile_store_stops_before_network() {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};

        let root = tempfile::tempdir().unwrap();
        let identity = root.path().join("device");
        let _ = keys::init(&identity).unwrap();
        let store = identity.join("crypto-profiles");
        let malformed = b"synthetic-damaged-local-store\n";
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&store)
            .unwrap()
            .write_all(malformed)
            .unwrap();

        // A numeric documentation address avoids DNS. The typed profile error
        // is returned by the client preflight before opening any route.
        let mut login = settings(identity);
        login.host = "192.0.2.1".into();
        login.spa_port = Some(2223);
        let (_owner, stop) = watch::channel(false);
        assert_eq!(
            login.run(stop, || panic!("must not authenticate")).await,
            DesktopSessionEnd::ProfileStoreUnavailable
        );
        assert_eq!(std::fs::read(store).unwrap(), malformed);
    }

    #[tokio::test]
    async fn waiting_worker_observes_stop_or_owner_drop() {
        let (owner, mut stop) = watch::channel(false);
        let worker = tokio::spawn(async move { stop_requested(&mut stop).await });
        owner.send(true).unwrap();
        worker.await.unwrap();
        let (owner, mut stop) = watch::channel(false);
        let worker = tokio::spawn(async move { stop_requested(&mut stop).await });
        drop(owner);
        worker.await.unwrap();
    }

    #[tokio::test]
    async fn attached_task_is_never_polled_when_stop_or_close_is_ready() {
        let (_owner, mut stop) = watch::channel(true);
        assert_eq!(
            drive_authenticated(&mut stop, std::future::ready(()), async {
                panic!("stopped task must not be polled");
            })
            .await,
            DesktopSessionEnd::StoppedLocally
        );
        let (_owner, mut stop) = watch::channel(false);
        assert_eq!(
            drive_authenticated(&mut stop, std::future::ready(()), async {
                panic!("closed task must not be polled");
            })
            .await,
            DesktopSessionEnd::SessionEnded
        );
    }

    #[tokio::test]
    async fn stopping_drops_an_active_task_before_returning() {
        struct Cleanup(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if let Some(done) = self.0.take() {
                    let _ = done.send(());
                }
            }
        }
        let (owner, mut stop) = watch::channel(false);
        let (began_tx, began_rx) = tokio::sync::oneshot::channel();
        let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
        let end = tokio::spawn(async move {
            drive_authenticated(&mut stop, std::future::pending(), async move {
                let _lifetime = Cleanup(Some(finished_tx));
                began_tx.send(()).unwrap();
                std::future::pending().await
            })
            .await
        });
        tokio::time::timeout(Duration::from_secs(2), began_rx)
            .await
            .unwrap()
            .unwrap();
        drop(owner);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), end)
                .await
                .unwrap()
                .unwrap(),
            DesktopSessionEnd::StoppedLocally
        );
        finished_rx.await.unwrap();
    }

    #[tokio::test]
    async fn draining_task_does_not_start_on_ready_shutdown() {
        let (_owner, mut stop) = watch::channel(true);
        assert_eq!(
            drive_draining(&mut stop, std::future::ready(()), |_| async {
                panic!("local stop wins before task creation");
            })
            .await,
            DesktopSessionEnd::StoppedLocally
        );
        let (_owner, mut stop) = watch::channel(false);
        assert_eq!(
            drive_draining(&mut stop, std::future::ready(()), |_| async {
                panic!("closed session must not create task");
            })
            .await,
            DesktopSessionEnd::SessionEnded
        );
    }

    async fn assert_drains_active_task(network_close: bool) {
        use tokio::sync::oneshot;
        let (owner, mut stop) = watch::channel(false);
        let (close_tx, close_rx) = oneshot::channel();
        let (start_tx, start_rx) = oneshot::channel();
        let (seen_tx, seen_rx) = oneshot::channel();
        let (cleanup_tx, cleanup_rx) = oneshot::channel();
        let end = tokio::spawn(async move {
            drive_draining(
                &mut stop,
                async { close_rx.await.unwrap() },
                |mut reason| async move {
                    assert!(reason.borrow().is_none());
                    start_tx.send(()).unwrap();
                    reason.changed().await.unwrap();
                    seen_tx.send(reason.borrow_and_update().unwrap()).unwrap();
                    cleanup_rx.await.unwrap();
                },
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(2), start_rx)
            .await
            .unwrap()
            .unwrap();
        let expected = if network_close {
            close_tx.send(()).unwrap();
            DesktopSessionEnd::SessionEnded
        } else {
            drop(owner);
            DesktopSessionEnd::StoppedLocally
        };
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), seen_rx)
                .await
                .unwrap()
                .unwrap(),
            expected
        );
        assert!(
            !end.is_finished(),
            "session returned before operation cleaned up"
        );
        cleanup_tx.send(()).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), end)
                .await
                .unwrap()
                .unwrap(),
            expected
        );
    }

    #[tokio::test]
    async fn owner_drop_notifies_and_joins_active_io() {
        assert_drains_active_task(false).await;
    }

    #[tokio::test]
    async fn transport_close_notifies_and_joins_active_io() {
        assert_drains_active_task(true).await;
    }

    #[tokio::test]
    async fn completed_task_requests_only_local_disposal() {
        let (_owner, mut stop) = watch::channel(false);
        assert_eq!(
            drive_authenticated(&mut stop, std::future::pending(), std::future::ready(())).await,
            DesktopSessionEnd::StoppedLocally
        );
    }

    #[test]
    fn endpoint_keeps_host_and_port_separate() {
        assert_eq!(
            endpoint_host("2001:db8::1").as_deref(),
            Some("[2001:db8::1]")
        );
        assert_eq!(
            endpoint_host("node.example.").as_deref(),
            Some("node.example.")
        );
        for bad in [
            "https://node",
            "node:443",
            "[::1]",
            "node/path",
            ".node",
            "node..test",
            "127.1",
            "999.1.1.1",
        ] {
            assert!(endpoint_host(bad).is_none());
        }
    }
}
