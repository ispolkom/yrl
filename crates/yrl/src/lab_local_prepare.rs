//! Dedicated authenticated local PREPARE, opt-in and not installed.
//! Neither success nor a response is an authorization to write or SERVE.
use std::{io, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

use crate::{
    activation_lock::ManagedServiceRole,
    activation_slot::{PreparedStateIntent, RetainedAuditFloor},
    session::Secure,
    wire::Frame,
};

const REQUEST: u8 = 240;
const OBSERVED: u8 = 241;
const VERSION: u8 = 1;
// Version, role, boot, base sequence, source epoch and generation,
// source manifest, transaction, target generation and manifest,
// source and intent ledgers, trust policy, and retained Audit floor.
const BODY: usize = 130 + 32 * 3 + 8 + 32;
const MAX_CIPHERTEXT: usize = BODY + 5 + 16;
const DEADLINE: Duration = Duration::from_secs(2);

/// An independently obtained proposal, not data accepted from a remote peer.
/// Both endpoints must obtain their own authoritative inputs independently.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrepareBinding {
    role: ManagedServiceRole,
    body: [u8; BODY],
}

impl PrepareBinding {
    pub fn new(
        role: ManagedServiceRole,
        boot: [u8; 16],
        intent: &PreparedStateIntent,
    ) -> io::Result<Self> {
        let id = match role {
            ManagedServiceRole::Broker => 1,
            ManagedServiceRole::Firewall => 2,
            _ => return Err(refused()),
        };
        let f = &intent.fence;
        if boot == [0; 16]
            || f.transaction_id == [0; 16]
            || f.base_seq == 0
            || f.source_generation == 0
            || f.source_epoch == 0
            || intent.target_generation <= f.source_generation
            || f.source_manifest_sha256 == [0; 32]
            || intent.target_manifest_sha256 == [0; 32]
            || intent.source_ledger_sha256 == [0; 32]
            || intent.ledger_sha256 == [0; 32]
            || intent.trust_sha256 == [0; 32]
        {
            return Err(refused());
        }
        let mut body = [0; BODY];
        body[..2].copy_from_slice(&[VERSION, id]);
        body[2..18].copy_from_slice(&boot);
        body[18..26].copy_from_slice(&f.base_seq.to_be_bytes());
        body[26..34].copy_from_slice(&f.source_epoch.to_be_bytes());
        body[34..42].copy_from_slice(&f.source_generation.to_be_bytes());
        body[42..74].copy_from_slice(&f.source_manifest_sha256);
        body[74..90].copy_from_slice(&f.transaction_id);
        body[90..98].copy_from_slice(&intent.target_generation.to_be_bytes());
        body[98..130].copy_from_slice(&intent.target_manifest_sha256);
        body[130..162].copy_from_slice(&intent.source_ledger_sha256);
        body[162..194].copy_from_slice(&intent.ledger_sha256);
        body[194..226].copy_from_slice(&intent.trust_sha256);
        match intent.retained_audit_floor {
            RetainedAuditFloor::Genesis => {}
            RetainedAuditFloor::Checkpoint { sequence, digest } => {
                if digest == [0; 32] {
                    return Err(refused());
                }
                body[226..234].copy_from_slice(&sequence.get().to_be_bytes());
                body[234..266].copy_from_slice(&digest);
            }
        }
        Ok(Self { role, body })
    }

    pub fn role(&self) -> ManagedServiceRole {
        self.role
    }

    #[cfg(test)]
    pub(crate) fn test_fixture_pin(&self) -> String {
        hex::encode(self.body)
    }

    fn frame(&self, kind: u8) -> Frame {
        Frame::new(kind, 0, self.body.to_vec())
    }

    fn check(&self, f: Frame, kind: u8) -> io::Result<()> {
        if f.kind != kind || f.stream != 0 || f.payload.as_slice() != self.body {
            return Err(refused());
        }
        Ok(())
    }
}

fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "local PREPARE refused")
}

fn timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "local PREPARE deadline")
}

async fn read_frame(stream: &mut UnixStream, secure: &Secure) -> io::Result<Frame> {
    let len = stream.read_u16().await? as usize;
    if len != MAX_CIPHERTEXT {
        return Err(refused());
    }
    let mut bytes = [0; MAX_CIPHERTEXT];
    stream.read_exact(&mut bytes).await?;
    secure.open(&bytes).map_err(|_| refused())
}

async fn write_frame(stream: &mut UnixStream, secure: &Secure, f: Frame) -> io::Result<()> {
    let bytes = secure.seal(&f).map_err(|_| refused())?;
    if bytes.len() != MAX_CIPHERTEXT {
        return Err(refused());
    }
    crate::session::write_msg(stream, &bytes).await
}

pub(crate) async fn exchange(
    stream: &mut UnixStream,
    secure: &Secure,
    binding: &PrepareBinding,
) -> io::Result<()> {
    tokio::time::timeout(DEADLINE, async {
        write_frame(stream, secure, binding.frame(REQUEST)).await?;
        binding.check(read_frame(stream, secure).await?, OBSERVED)
    })
    .await
    .map_err(|_| timeout())?
}

/// On the dedicated AF_UNIX connection, authenticate the independently
/// pinned coordinator with the existing LocalIpc handshake, then perform
/// one observation. The CLOSED check reads local trusted state and must
/// not perform service work or persist a serving permit.
pub async fn authenticate_and_observe_on_role_side(
    mut stream: UnixStream,
    own_role_key: &crate::key_types::KeyPair,
    pinned_coordinator: &[u8; 32],
    expected: &PrepareBinding,
    check_closed: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let secure = tokio::time::timeout(
        DEADLINE,
        crate::session::client_handshake(
            &mut stream,
            own_role_key,
            pinned_coordinator,
            crate::session::REKEY_EVERY,
        ),
    )
    .await
    .map_err(|_| timeout())?
    .map_err(|_| refused())?;
    observe_on_role_side(stream, secure, expected, check_closed).await
}

async fn observe_on_role_side(
    mut stream: UnixStream,
    secure: Secure,
    expected: &PrepareBinding,
    check_closed: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    tokio::time::timeout(DEADLINE, async {
        expected.check(read_frame(&mut stream, &secure).await?, REQUEST)?;
        check_closed()?;
        write_frame(&mut stream, &secure, expected.frame(OBSERVED)).await
    })
    .await
    .map_err(|_| timeout())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{activation_codec::ClosingFenceClaim, key_types};

    fn binding(role: ManagedServiceRole, boot: u8, transaction: u8, target: u8) -> PrepareBinding {
        bound_to_boot(role, [boot; 16], transaction, target)
    }

    fn bound_to_boot(
        role: ManagedServiceRole,
        boot: [u8; 16],
        transaction: u8,
        target: u8,
    ) -> PrepareBinding {
        PrepareBinding::new(
            role,
            boot,
            &PreparedStateIntent {
                fence: ClosingFenceClaim {
                    base_seq: 4,
                    source_epoch: 7,
                    source_generation: 101,
                    source_manifest_sha256: [1; 32],
                    transaction_id: [transaction; 16],
                },
                target_generation: 102,
                target_manifest_sha256: [target; 32],
                source_ledger_sha256: [3; 32],
                retained_audit_floor: RetainedAuditFloor::Genesis,
                ledger_sha256: [4; 32],
                trust_sha256: [5; 32],
            },
        )
        .unwrap()
    }

    async fn pair() -> (UnixStream, Secure, UnixStream, Secure) {
        let (mut role, mut coord) = UnixStream::pair().unwrap();
        let server = key_types::generate();
        let client = key_types::generate();
        let authorized = [key_types::Authorized {
            public: client.public.clone(),
            label: String::new(),
            rights: Vec::new(),
        }];
        let (a, b) = tokio::join!(
            crate::session::client_handshake(
                &mut role,
                &client,
                &server.public,
                crate::session::REKEY_EVERY
            ),
            crate::session::server_handshake(
                &mut coord,
                &server,
                &authorized,
                crate::session::REKEY_EVERY
            ),
        );
        (coord, b.unwrap().0, role, a.unwrap())
    }

    #[tokio::test]
    async fn isolated_authenticated_local_prepare_observes_each_role() {
        for role_id in [ManagedServiceRole::Broker, ManagedServiceRole::Firewall] {
            let b = binding(role_id, 1, 1, 2);
            let (role, mut coord) = UnixStream::pair().unwrap();
            let server = key_types::generate();
            let client = key_types::generate();
            let pin: [u8; 32] = server.public.as_slice().try_into().unwrap();
            let authorized = [key_types::Authorized {
                public: client.public.clone(),
                label: String::new(),
                rights: Vec::new(),
            }];
            let exchange_as_coordinator = async {
                let (co, _) = crate::session::server_handshake(
                    &mut coord,
                    &server,
                    &authorized,
                    crate::session::REKEY_EVERY,
                )
                .await
                .unwrap();
                exchange(&mut coord, &co, &b).await
            };
            let (a, r) = tokio::join!(
                exchange_as_coordinator,
                authenticate_and_observe_on_role_side(role, &client, &pin, &b, || Ok(()))
            );
            a.unwrap();
            r.unwrap();
        }
    }

    #[tokio::test]
    async fn isolated_local_prepare_refuses_disagreement_before_policy_callback() {
        let request = binding(ManagedServiceRole::Broker, 1, 1, 2);
        let mut ledger = request.clone();
        ledger.body[162] ^= 1;
        let mut audit = request.clone();
        audit.body[265] ^= 1;
        for expected in [
            binding(ManagedServiceRole::Firewall, 1, 1, 2),
            binding(ManagedServiceRole::Broker, 9, 1, 2),
            binding(ManagedServiceRole::Broker, 1, 9, 2),
            binding(ManagedServiceRole::Broker, 1, 1, 9),
            ledger,
            audit,
        ] {
            let (mut coord, co, role, ro) = pair().await;
            let (a, r) = tokio::join!(
                exchange(&mut coord, &co, &request),
                observe_on_role_side(role, ro, &expected, || panic!(
                    "mismatch must not reach CLOSED check"
                ))
            );
            assert!(a.is_err());
            assert_eq!(r.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[tokio::test]
    async fn isolated_local_prepare_refuses_if_fresh_closed_check_rejects() {
        let b = binding(ManagedServiceRole::Firewall, 1, 1, 2);
        let (mut coord, co, role, ro) = pair().await;
        let (a, r) = tokio::join!(
            exchange(&mut coord, &co, &b),
            observe_on_role_side(role, ro, &b, || Err(refused()))
        );
        assert!(a.is_err());
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn isolated_local_prepare_bounds_ciphertext_before_reading_body() {
        let b = binding(ManagedServiceRole::Broker, 1, 1, 2);
        let (mut coord, _co, role, ro) = pair().await;
        coord.write_u16(u16::MAX).await.unwrap();
        let r =
            observe_on_role_side(role, ro, &b, || panic!("bad length must not reach policy")).await;
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn isolated_local_prepare_requires_the_configured_coordinator() {
        let b = binding(ManagedServiceRole::Broker, 1, 1, 2);
        let (role, mut coord) = UnixStream::pair().unwrap();
        let server = key_types::generate();
        let different = key_types::generate();
        let pin: [u8; 32] = different.public.as_slice().try_into().unwrap();
        let client = key_types::generate();
        let authorized = [key_types::Authorized {
            public: client.public.clone(),
            label: String::new(),
            rights: Vec::new(),
        }];
        let peer = async move {
            crate::session::server_handshake(
                &mut coord,
                &server,
                &authorized,
                crate::session::REKEY_EVERY,
            )
            .await
        };
        let (a, r) = tokio::join!(
            peer,
            authenticate_and_observe_on_role_side(role, &client, &pin, &b, || panic!(
                "untrusted coordinator reached policy"
            ))
        );
        assert!(a.is_err());
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn isolated_local_prepare_stalled_role_cannot_be_counted() {
        let b = binding(ManagedServiceRole::Firewall, 1, 1, 2);
        let (mut coord, co, _role, _ro) = pair().await;
        let r = exchange(&mut coord, &co, &b).await;
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    #[ignore = "child of the isolated PREPARE process fixture"]
    fn lab_prepare_role_worker() {
        use std::{
            fs::File,
            io::{BufRead, Write},
        };
        let socket = std::env::var_os("YRL_TEST_LAB_PREPARE_SOCKET").unwrap();
        let role = match std::env::var("YRL_TEST_LAB_PREPARE_ROLE").unwrap().as_str() {
            "broker" => ManagedServiceRole::Broker,
            "firewall" => ManagedServiceRole::Firewall,
            _ => panic!("unexpected fixture role"),
        };
        let boot = crate::activation_lock::observe_boot_id(&File::open("/proc").unwrap()).unwrap();
        let coordinated_fixture = std::env::var("YRL_TEST_LAB_PREPARE_PUBLIC_FIXTURE_PIN").ok();
        let expected = if let Some(ref encoded) = coordinated_fixture {
            // Public synthetic expectation supplied before the peer opens
            // the socket; no data from the request can supply this pin.
            let body: [u8; BODY] = hex::decode(encoded).unwrap().try_into().unwrap();
            assert!(body[2..18] == boot);
            assert_eq!(body[..2], [VERSION, if role == ManagedServiceRole::Broker { 1 } else { 2 }]);
            PrepareBinding { role, body }
        } else {
            bound_to_boot(role, boot, 7, 9)
        };
        let own = key_types::generate();
        println!("\nLAB_PREPARE_PUBLIC={}", hex::encode(&own.public));
        io::stdout().flush().unwrap();
        let mut input = io::stdin().lock();
        let mut peer = String::new();
        assert_ne!(input.read_line(&mut peer).unwrap(), 0);
        let pin: [u8; 32] = hex::decode(peer.trim()).unwrap().try_into().unwrap();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let stream = UnixStream::connect(socket).await.unwrap();
                authenticate_and_observe_on_role_side(stream, &own, &pin, &expected, || {
                    if coordinated_fixture.is_some() {
                        println!("LAB_PREPARE_CHECKED_REQUEST");
                        io::stdout().flush()?;
                        let mut go = String::new();
                        input.read_line(&mut go)?;
                        assert_eq!(go.trim(), "continue");
                    }
                    Ok(())
                }).await.unwrap();
                if coordinated_fixture.is_some() {
                    println!("LAB_PREPARE_REPLY_SENT");
                    io::stdout().flush().unwrap();
                }
            });
        let mut release = String::new();
        let _ = input.read_line(&mut release);
    }

    #[tokio::test]
    async fn local_prepare_pins_a_distinct_process_and_rechecks_closed() {
        exercise_process_fixture(false).await;
    }

    #[tokio::test]
    #[ignore = "requires the isolated Debian guest with no external interfaces"]
    async fn lab_prepare_guest_separates_role_principals() {
        use std::{fs, path::Path};

        assert_eq!(unsafe { libc::geteuid() }, 0);
        let mut interfaces: Vec<_> = fs::read_dir(Path::new("/sys/class/net"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        interfaces.sort();
        assert_eq!(interfaces, ["lo"]);
        assert_eq!(
            std::env::var("YRL_TEST_LAB_GUEST_FIXTURE").as_deref(),
            Ok("isolated-debian")
        );
        exercise_process_fixture(true).await;
    }

    async fn exercise_process_fixture(separate_role_principals: bool) {
        use crate::activation_lock::{
            authenticate_retained_managed_ipc, observe_boot_id, observe_process_start_ticks,
            retain_stop_process, ManagedIpcPeerPin,
        };
        use std::{
            cell::Cell,
            fs::{self, File},
            num::NonZeroU32,
            os::unix::fs::{chown, PermissionsExt},
            process::Stdio,
        };
        use tokio::{
            io::{AsyncBufReadExt, AsyncWriteExt},
            net::UnixListener,
        };
        let proc = File::open("/proc").unwrap();
        let boot = observe_boot_id(&proc).unwrap();
        let server = key_types::generate();
        for (role, role_name, close_changed, fixture_id) in [
            (ManagedServiceRole::Broker, "broker", false, 61031),
            (ManagedServiceRole::Firewall, "firewall", true, 61032),
        ] {
            let d = tempfile::tempdir().unwrap();
            let socket = d.path().join("prepare.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let executable = std::env::current_exe().unwrap();
            let (mut command, uid, gid) = if separate_role_principals {
                // Both role principals are fixture-only numeric IDs. No
                // account, installed service, or service socket is modified.
                chown(d.path(), None, Some(fixture_id)).unwrap();
                fs::set_permissions(d.path(), fs::Permissions::from_mode(0o750)).unwrap();
                chown(&socket, None, Some(fixture_id)).unwrap();
                fs::set_permissions(&socket, fs::Permissions::from_mode(0o620)).unwrap();
                let mut command = tokio::process::Command::new("/usr/bin/setpriv");
                command
                    .arg(format!("--reuid={fixture_id}"))
                    .arg(format!("--regid={fixture_id}"))
                    .args([
                        "--clear-groups",
                        "--no-new-privs",
                        "--bounding-set=-all",
                        "--inh-caps=-all",
                        "--ambient-caps=-all",
                        "--",
                    ])
                    .arg(&executable);
                (command, fixture_id, fixture_id)
            } else {
                (
                    tokio::process::Command::new(executable),
                    unsafe { libc::geteuid() },
                    unsafe { libc::getegid() },
                )
            };
            let mut child = command
                .args([
                    "--ignored",
                    "--exact",
                    "lab_local_prepare::tests::lab_prepare_role_worker",
                    "--nocapture",
                ])
                .env("YRL_TEST_LAB_PREPARE_SOCKET", &socket)
                .env("YRL_TEST_LAB_PREPARE_ROLE", role_name)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let pid = NonZeroU32::new(child.id().unwrap()).unwrap();
            let mut ctl = child.stdin.take().unwrap();
            let mut out = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
            let public_key = tokio::time::timeout(DEADLINE, async {
                while let Some(line) = out.next_line().await.unwrap() {
                    if let Some(key) = line.strip_prefix("LAB_PREPARE_PUBLIC=") {
                        return <[u8; 32]>::try_from(hex::decode(key).unwrap()).unwrap();
                    }
                }
                panic!("worker ended before public key");
            })
            .await
            .unwrap();
            let retained = retain_stop_process(
                &proc,
                boot,
                pid,
                observe_process_start_ticks(&proc, pid).unwrap(),
            )
            .unwrap();
            ctl.write_all(format!("{}\n", hex::encode(&server.public)).as_bytes())
                .await
                .unwrap();
            let (stream, _) = tokio::time::timeout(DEADLINE, listener.accept())
                .await
                .unwrap()
                .unwrap();
            let pin = ManagedIpcPeerPin {
                role,
                uid,
                gid,
                public_key,
            };
            let peer = authenticate_retained_managed_ipc(stream, &retained, pin, &server)
                .await
                .unwrap();
            let bound = bound_to_boot(role, boot, 7, 9);
            let calls = Cell::new(0);
            let result = peer
                .observe_lab_prepare(&bound, || {
                    calls.set(calls.get() + 1);
                    if close_changed && calls.get() == 2 {
                        return Err(refused());
                    }
                    Ok(())
                })
                .await;
            assert_eq!(calls.get(), 2);
            if close_changed {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            } else {
                result.unwrap();
            }
            drop(ctl);
            assert!(tokio::time::timeout(DEADLINE, child.wait())
                .await
                .unwrap()
                .unwrap()
                .success());
        }
    }
}
