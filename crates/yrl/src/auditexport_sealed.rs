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
        if self.files > FILE_LIMIT || self.total > PACKAGE_BYTES_MAX || self.audit > AUDIT_BYTES_MAX
        {
            bail!("sealed Audit package exceeds copy limits");
        }
        Ok(())
    }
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
    stable_destination_parent(&parent, &source)?;
    let parent_view = fd_view(&parent)?;
    let output = parent_view.join(leaf);

    let manifest = read_pinned_export_metadata_file(open_at(
        &source,
        OsStr::new("manifest.txt"),
        LEAF_FLAGS,
    )?)?;
    let auth = read_pinned_export_metadata_file(open_at(
        &source,
        OsStr::new("manifest.auth"),
        LEAF_FLAGS,
    )?)?;
    authenticated_export_anchor(&manifest, &auth, Some(trusted))?;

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
    };
    for (name, body) in [("manifest.txt", &manifest), ("manifest.auth", &auth)] {
        budget.add(body.len() as u64, false)?;
        let mut f = create_output(&stage.path.join(name))?;
        f.write_all(body)?;
        f.sync_all()?;
    }
    copy_checked_contents(&source, &stage.path, 0, &mut budget)?;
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
