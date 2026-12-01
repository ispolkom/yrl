#![cfg(windows)]

use yrl::crypto_profile::{Context, ProfileStore, CLASSICAL_V1};

#[test]
fn dpapi_profile_floor_survives_reopen_and_corruption_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profiles.bin");
    let peer = [7u8; 32];

    {
        let mut store = ProfileStore::open(&path).unwrap();
        assert_eq!(store.minimum(Context::Executor, &peer, 0), 0);
        store.remember(Context::Executor, &peer, CLASSICAL_V1).unwrap();
        assert!(store.remember(Context::Executor, &peer, 0).is_err());
        assert!(ProfileStore::open(&path).is_err(), "one writer owns the store");
    }

    let stored = std::fs::read(&path).unwrap();
    assert!(!stored.windows(b"YRL-WINDOWS-PROFILES-V1".len()).any(|x| x == b"YRL-WINDOWS-PROFILES-V1"));
    let reopened = ProfileStore::open(&path).unwrap();
    assert_eq!(reopened.minimum(Context::Executor, &peer, 0), CLASSICAL_V1);
    drop(reopened);

    std::fs::write(&path, b"corrupt").unwrap();
    assert!(ProfileStore::open(&path).is_err(), "tampering cannot reset the floor");
}
