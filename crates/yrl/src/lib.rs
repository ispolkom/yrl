//! YRL v0.1 (docs/WIRE.md, docs/THREATS.md): a direct TCP connection protected by Noise IK, authorized keys, login + password, structured exec. No NAT, no relay: those come later.
#[cfg(unix)]
pub mod audit;
#[cfg(unix)]
pub mod auditlog;
#[cfg(unix)]
pub mod auditsegments;
#[cfg(unix)]
pub mod auditexport;
#[cfg(unix)]
pub mod auditkeys;
#[cfg(unix)]
pub mod auditsign;
#[cfg(unix)]
pub mod broker;
pub mod build_capabilities;
pub mod client;
pub mod client_transport;
pub mod client_tun;
#[cfg(target_os = "linux")]
pub mod desktop_session;
#[cfg(target_os = "linux")]
pub mod desktop_save;
#[cfg(target_os = "linux")]
pub mod desktop_download_codec;
#[cfg(unix)]
pub mod enroll;
pub mod enroll_wire;
#[cfg(unix)]
pub mod exec;
#[cfg(unix)]
pub mod executor;
#[cfg(feature = "fido2")]
pub mod fido;
#[cfg(unix)]
pub mod disk;
#[cfg(unix)]
pub mod ipc;
#[cfg(unix)]
pub mod ipc_admission;
pub mod filewire;
#[cfg(unix)]
pub mod firewall;
#[cfg(unix)]
pub mod fshelper;
#[cfg(unix)]
pub mod gatenet;
#[cfg(unix)]
pub mod files;
#[cfg(unix)]
pub mod fsops;
pub mod fswire;
pub mod local_directory;
#[cfg(unix)]
pub mod identity;
#[cfg(unix)]
pub mod install;
#[cfg(target_os = "linux")]
pub mod activation_codec;
#[cfg(target_os = "linux")]
pub mod activation_audit;
#[cfg(target_os = "linux")]
pub mod activation_audit_h;
#[cfg(target_os = "linux")]
pub mod activation_recovery_claims;
#[cfg(target_os = "linux")]
pub mod activation_lock;
#[cfg(all(target_os = "linux", feature = "lab-local-prepare"))]
pub mod lab_local_prepare;
#[cfg(target_os = "linux")]
pub mod activation_slot;
#[cfg(unix)]
pub mod keys;
pub mod key_types;
#[cfg(unix)]
pub mod keylife;
pub mod link;
pub mod network;
#[cfg(unix)]
pub mod opjournal;
pub mod opstatus;
#[cfg(unix)]
pub mod pty;
pub mod prompt;
pub mod relay;
pub mod resources;
#[cfg(unix)]
pub mod release;
#[cfg(all(unix, not(target_os = "android")))]
pub mod sandbox;
#[cfg(unix)]
pub mod cgroup;
pub mod crypto_profile;
#[cfg(windows)]
mod profile_store_windows;
pub mod crypto_support;
#[cfg(feature = "hybrid-signatures")]
pub mod hybrid_signature;
#[cfg(feature = "opaque-rfc9807")]
pub mod opaque_auth;
#[cfg(unix)]
pub mod server;
#[cfg(unix)]
pub mod spa;
pub mod spa_wire;
#[cfg(unix)]
pub mod stepup;
pub mod stepup_wire;
pub mod session;
pub mod throttle;
#[cfg(feature = "tpm2")]
pub mod tpm;
#[cfg(unix)]
pub mod tunnel;
pub mod udp;
#[cfg(unix)]
pub mod update;
pub mod tunwire;
#[cfg(unix)]
pub mod watchdog;
#[cfg(unix)]
pub mod users;
#[cfg(unix)]
pub mod visual;
pub mod wire;

#[cfg(all(target_os = "linux", feature = "lab-installed-audit"))]
#[doc(hidden)]
pub mod installed_audit_lab;
