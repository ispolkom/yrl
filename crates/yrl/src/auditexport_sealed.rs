//! Linux-only copier of an already authenticated Audit package. No signer,
//! no service handle, no live journal snapshot and no new trusted statement.
use super::{
    authenticated_export_anchor, copy_snapshot_file, export_file, read_pinned_export_metadata_file,
    verify_export_pinned, OwnedAuditStage, Public,
};
use anyhow::{bail, Context, Result};
use argon2::password_hash::rand_core::{OsRng, RngCore};
use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const DIRECTORY_FLAGS: i32 = libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const LEAF_FLAGS: i32 = libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
const FILE_LIMIT: usize = 4099;
const AUDIT_BYTES_MAX: u64 = 8 << 30;
const PACKAGE_BYTES_MAX: u64 = 16 << 30;

fn open_directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(DIRECTORY_FLAGS)
        .open(path)
}

fn open_at(dir: &File, name: &OsStr, flags: i32) -> io::Result<File> {
    let c = CString::new(name.as_bytes())?;
    // A held directory descriptor plus an allowed individual path component
    // decouples reads from any replacement of the source's external name.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), libc::O_RDONLY | flags) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

fn fd_view(dir: &File) -> Result<PathBuf> {
    // std::fs directory iteration is path based. Require the actual procfs FD
    // view and ensure it resolves to the same open directory; individual leaf
    // opens still use openat with O_NOFOLLOW.
    let chk = open_directory(Path::new("/proc/self/fd"))?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(chk.as_raw_fd(), &mut stat) } < 0 || stat.f_type as u64 != 0x9fa0 {
        bail!("verified procfs descriptor view required for sealed Audit copy");
    }
    let p = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    let file = dir.metadata()?;
    let view = fs::metadata(&p)?;
    if !file.is_dir() || !view.is_dir() || (file.dev(), file.ino()) != (view.dev(), view.ino()) {
        bail!("inconsistent sealed Audit directory descriptor");
    }
    Ok(p)
}

fn mount_id(dir: &File) -> io::Result<u64> {
    let mut metadata: libc::statx = unsafe { std::mem::zeroed() };
    let result = unsafe {
        libc::statx(
            dir.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            &mut metadata,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if metadata.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "mount identity unavailable",
        ));
    }
    Ok(metadata.stx_mnt_id)
}

fn stable_destination_parent(parent: &File, source: &File) -> Result<()> {
    use std::collections::HashSet;
    let parent_meta = parent.metadata()?;
    let uid = unsafe { libc::geteuid() };
    if parent_meta.uid() != uid || parent_meta.mode() & 0o022 != 0 {
        bail!("sealed Audit destination must have an owned, non-shared parent");
    }
    // A bind mount could make a descendant of the source appear outside
    // it in a different path ancestry. Limit the first copy API to the
    // same identified mount, then reject actual source ancestry.
    let mount = mount_id(source)?;
    if mount_id(parent)? != mount {
        bail!("sealed Audit copy requires the same stable mount");
    }

    fn inode(f: &File) -> io::Result<(u64, u64)> {
        let m = f.metadata()?;
        Ok((m.dev(), m.ino()))
    }
    fn parent_of(f: &File) -> io::Result<File> {
        open_at(f, OsStr::new(".."), DIRECTORY_FLAGS)
    }

    let source_node = inode(source)?;
    let mut ancestors = HashSet::new();
    let mut at = source.try_clone()?;
    for _ in 0..256 {
        let id = inode(&at)?;
        ancestors.insert(id);
        let next = parent_of(&at)?;
        if mount_id(&next)? != mount || inode(&next)? == id {
            break;
        }
        at = next;
    }

    let mut child = parent.try_clone()?;
    for _ in 0..256 {
        let c = child.metadata()?;
        let id = (c.dev(), c.ino());
        if id == source_node {
            bail!("sealed Audit copy destination must be outside its source");
        }
        // Check the destination branch up to and including the common
        // ancestor. Moving that entire subtree above this point moves both
        // directories, not one beneath the other. The destination branch
        // below it cannot be moved by an untrusted UID.
        let root_sticky_directory = c.uid() == 0 && c.mode() & 0o1000 != 0;
        if (c.uid() != 0 && c.uid() != uid) || (c.mode() & 0o022 != 0 && !root_sticky_directory) {
            bail!("sealed Audit destination has an untrusted ancestor");
        }
        if ancestors.contains(&id) {
            return Ok(());
        }
        let next = parent_of(&child)?;
        if mount_id(&next)? != mount || inode(&next)? == id {
            break;
        }
        child = next;
    }
    bail!("sealed Audit source/destination ancestry is ambiguous or too deep")
}

struct Budget {
    files: usize,
    total: u64,
    audit: u64,
    package_limit: u64,
}
impl Budget {
    fn add(&mut self, len: u64, audit: bool) -> Result<()> {
        self.files += 1;
        self.total = self
            .total
            .checked_add(len)
            .context("sealed Audit package size overflow")?;
        if audit {
            self.audit = self
                .audit
                .checked_add(len)
                .context("sealed Audit journal size overflow")?;
        }
        if self.files > FILE_LIMIT || self.total > self.package_limit || self.audit > AUDIT_BYTES_MAX
        {
            bail!("sealed Audit package exceeds copy limits");
        }
        Ok(())
    }
}

// Check the authenticated declared package size before reserving a staging
// directory. This is only an early refusal; actual copy accounting and the
// independent verification of the private copy still run afterwards.
fn declared_copy_size(manifest: &[u8], auth_len: usize, package_limit: u64) -> Result<u64> {
    let mut budget = Budget { files: 0, total: 0, audit: 0, package_limit };
    budget.add(u64::try_from(manifest.len())?, false)?;
    budget.add(u64::try_from(auth_len)?, false)?;
    let body = std::str::from_utf8(manifest)?.strip_suffix('\n')
        .context("sealed Audit manifest lacks final newline")?;
    let mut lines = body.split('\n');
    if lines.next() != Some("YRL-AUDIT-EXPORT-MANIFEST-1") {
        bail!("invalid authenticated Audit manifest header");
    }
    let mut previous = None;
    for line in lines {
        let mut fields = line.splitn(3, ' ');
        let size = fields.next().context("missing declared length")?;
        let digest = fields.next().context("missing declared digest")?;
        let path = fields.next().context("missing declared path")?;
        let len: u64 = size.parse().context("invalid declared length")?;
        if size != len.to_string() || digest.len() != 64
            || !digest.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            || previous.is_some_and(|p| p >= path) {
            bail!("noncanonical authenticated Audit manifest entry");
        }
        let parts: Vec<_> = path.split('/').collect();
        let audit = match parts.as_slice() {
            ["events.ndjson"] => false,
            ["audit", name] if export_file(name, 0) => true,
            ["audit", "keys", name] if export_file(name, 1) => true,
            _ => bail!("unexpected path in authenticated Audit manifest"),
        };
        budget.add(len, audit)?;
        previous = Some(path);
    }
    Ok(budget.total)
}

fn budget_fits_available_space(required: u64, blocks: u64, block_size: u64) -> Result<()> {
    if block_size == 0 { bail!("sealed Audit destination capacity is unavailable"); }
    if u128::from(required) > u128::from(blocks) * u128::from(block_size) {
        bail!("insufficient destination space for declared sealed Audit package");
    }
    Ok(())
}

fn check_declared_space(parent: &File, required: u64) -> Result<()> {
    let mut capacity: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatvfs(parent.as_raw_fd(), &mut capacity) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // Available blocks rather than blocks reserved for privileged writers.
    budget_fits_available_space(required, capacity.f_bavail as u64, capacity.f_frsize as u64)
}

fn create_output(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

fn copy_checked_contents(src: &File, dst: &Path, depth: usize, budget: &mut Budget) -> Result<()> {
    for entry in fs::read_dir(fd_view(src)?)? {
        let name = entry?.file_name();
        let text = name.to_str().context("invalid sealed Audit filename")?;
        if (depth == 0 && text == "audit") || (depth == 1 && text == "keys") {
            let from = open_at(src, &name, DIRECTORY_FLAGS)?;
            let into = dst.join(&name);
            fs::DirBuilder::new().mode(0o700).create(&into)?;
            copy_checked_contents(&from, &into, depth + 1, budget)?;
            File::open(&into)?.sync_all()?;
            continue;
        }
        if depth == 0 && matches!(text, "manifest.txt" | "manifest.auth") {
            // The exact initially authenticated bytes are written by the
            // caller below; never reopen these through the untrusted source.
            continue;
        }
        if !(depth == 0 && text == "events.ndjson" || depth > 0 && export_file(text, depth - 1)) {
            bail!("unexpected leaf in sealed Audit source");
        }
        let from = open_at(src, &name, LEAF_FLAGS)?;
        let meta = from.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 {
            bail!("unsafe leaf in sealed Audit source");
        }
        budget.add(meta.len(), depth > 0)?;
        let mut to = create_output(&dst.join(&name))?;
        copy_snapshot_file(from, &mut to, meta.len())?;
        to.sync_all()?;
    }
    Ok(())
}

/// Copy an already signed package to a new directory without replacing
/// anything. The signer pin must come from an independent trusted source.
/// This Linux helper neither grants read authorization nor calls a writer.
/// An error syncing the parent after publication is not proof of rollback.
pub fn copy_sealed_pinned(source: &Path, destination: &Path, trusted: &Public) -> Result<()> {
    let source = open_directory(source).context("open sealed Audit source directory")?;
    let parent_path = destination
        .parent()
        .context("sealed Audit copy needs a parent")?;
    let leaf = destination
        .file_name()
        .context("sealed Audit copy needs a name")?;
    let parent = open_directory(if parent_path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent_path
    })
    .context("open sealed Audit destination parent")?;
    copy_between(&source, &parent, leaf, trusted, None, PACKAGE_BYTES_MAX)
}

/// Run a diagnostic against a bounded verified private copy. Refuse a
/// scratch parent inside the source before creating any temporary path.
/// It must already be on the same trusted mount as the sealed source.
pub(crate) fn with_private_sealed_copy<T>(
    source: &Path, scratch: &Path, trusted: &Public, manifest_sha256: [u8; 32],
    package_limit: u64, inspect: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    let source = open_directory(source).context("open sealed diagnostic source")?;
    let scratch = open_directory(scratch).context("open private diagnostic scratch parent")?;
    stable_destination_parent(&scratch, &source)?;
    let holder = tempfile::Builder::new().prefix(".yrl-audit-observe-")
        .tempdir_in(fd_view(&scratch)?)?;
    let result = (|| {
        let parent = open_directory(holder.path())?;
        let leaf = OsStr::new("sealed");
        copy_between(&source, &parent, leaf, trusted, Some(manifest_sha256), package_limit)?;
        inspect(&holder.path().join(leaf))
    })();
    let cleanup = holder.close().context("could not remove private Audit diagnostic scratch");
    match (result, cleanup) {
        (Ok(v), Ok(())) => Ok(v),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(error.context(format!("{cleanup:#}"))),
    }
}

fn copy_between(
    source: &File, parent: &File, leaf: &OsStr, trusted: &Public,
    expected_manifest_sha256: Option<[u8; 32]>, package_limit: u64,
) -> Result<()> {
    use sha2::{Digest, Sha256};
    if package_limit == 0 || package_limit > PACKAGE_BYTES_MAX {
        bail!("invalid sealed Audit copy size limit");
    }
    stable_destination_parent(parent, source)?;
    let parent_view = fd_view(parent)?;
    let output = parent_view.join(leaf);

    let manifest = read_pinned_export_metadata_file(open_at(
        source,
        OsStr::new("manifest.txt"),
        LEAF_FLAGS,
    )?)?;
    let auth = read_pinned_export_metadata_file(open_at(
        source,
        OsStr::new("manifest.auth"),
        LEAF_FLAGS,
    )?)?;
    authenticated_export_anchor(&manifest, &auth, Some(trusted))?;
    if expected_manifest_sha256.is_some_and(|expected| <[u8; 32]>::from(Sha256::digest(&manifest)) != expected) {
        bail!("sealed Audit package differs from the independently pinned manifest");
    }
    let required = declared_copy_size(&manifest, auth.len(), package_limit)?;
    check_declared_space(parent, required)?;

    let mut random = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut random)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let temp = parent_view.join(format!(".yrl-sealed-export-{}", hex::encode(random)));
    let mut stage = OwnedAuditStage::create(temp).context("reserve private sealed Audit copy")?;
    let mut budget = Budget {
        files: 0,
        total: 0,
        audit: 0,
        // Never consume more logical bytes than the authenticated preflight
        // declared, even if the source changes before copying.
        package_limit: required,
    };
    for (name, body) in [("manifest.txt", &manifest), ("manifest.auth", &auth)] {
        budget.add(body.len() as u64, false)?;
        let mut f = create_output(&stage.path.join(name))?;
        f.write_all(body)?;
        f.sync_all()?;
    }
    copy_checked_contents(source, &stage.path, 0, &mut budget)?;
    if budget.total != required { bail!("sealed Audit copy size differs from its authenticated declaration"); }
    // Verify only the copied private directory. Authenticated digest/length
    // checks prevent a mixed or concurrently changed source from publishing
    // nonmatching bytes even if individual file sizes were unchanged.
    verify_export_pinned(&stage.path, trusted)?;
    File::open(&stage.path)?.sync_all()?;
    stage.publish_to(&output)?;
    parent
        .sync_all()
        .context("sealed Audit copy published; parent sync not confirmed")?;
    Ok(())
}

#[cfg(test)]
mod preflight_tests {
    use super::*;

    fn synthetic(entries: &[(u64, &str)]) -> Vec<u8> {
        let mut text = String::from("YRL-AUDIT-EXPORT-MANIFEST-1\n");
        for (len, path) in entries { text.push_str(&format!("{} {} {}\n", len, "0".repeat(64), path)); }
        text.into_bytes()
    }

    #[test]
    fn declared_budget_includes_metadata_and_refuses_excess() {
        let data = synthetic(&[(13, "events.ndjson")]);
        let exact = data.len() as u64 + 7 + 13;
        assert_eq!(declared_copy_size(&data, 7, exact).unwrap(), exact);
        assert!(declared_copy_size(&data, 7, exact - 1).is_err());
        assert!(declared_copy_size(&synthetic(&[(u64::MAX,"events.ndjson")]), 7, PACKAGE_BYTES_MAX).is_err());
    }

    #[test]
    fn declared_budget_rejects_noncanonical_entries() {
        let duplicate = synthetic(&[(1,"events.ndjson"),(2,"events.ndjson")]);
        assert!(declared_copy_size(&duplicate, 5, PACKAGE_BYTES_MAX).is_err());
        assert!(declared_copy_size(&synthetic(&[(1,"unknown.txt")]), 5, PACKAGE_BYTES_MAX).is_err());
        let mut no_lf = synthetic(&[(1,"events.ndjson")]);no_lf.pop();
        assert!(declared_copy_size(&no_lf, 5, PACKAGE_BYTES_MAX).is_err());
    }

    #[test]
    fn available_capacity_is_bounded_and_not_a_durability_claim() {
        assert!(budget_fits_available_space(8192, 2, 4096).is_ok());
        assert!(budget_fits_available_space(8193, 2, 4096).is_err());
        assert!(budget_fits_available_space(1, 0, 4096).is_err());
        assert!(budget_fits_available_space(0, 100, 0).is_err());
        assert!(budget_fits_available_space(u64::MAX, u64::MAX, u64::MAX).is_ok());
    }
}
