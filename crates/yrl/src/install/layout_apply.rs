//! Apply ownership and modes to an opened Unix tree. No ownership or
//! chmod operation resolves the original installation pathname again.
use super::{Item, Kind, Names, Problem};
use anyhow::{bail, Context, Result};
use std::ffi::{CStr, CString};
use std::fs::{File, Metadata, Permissions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path};

const DIR_FLAGS: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
#[cfg(target_os = "linux")]
const FILE_FLAGS: libc::c_int = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
#[cfg(not(target_os = "linux"))]
const FILE_FLAGS: libc::c_int = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC;

fn at(parent: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    let descriptor = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    if descriptor < 0 { return Err(io::Error::last_os_error()); }
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(descriptor) }))
}

fn components(path: &Path, base: bool) -> Result<Vec<CString>> {
    path.components().filter_map(|part| match part {
        Component::Normal(name) => Some(CString::new(name.as_bytes()).map_err(Into::into)),
        Component::CurDir | Component::RootDir if base => None,
        _ => Some(Err(anyhow::anyhow!("installation path must contain only real directory components"))),
    }).collect()
}

fn directory(parent: &File, leaf: &CStr, create: bool) -> io::Result<File> {
    match at(parent, leaf, DIR_FLAGS) {
        Err(err) if create && err.kind() == io::ErrorKind::NotFound => {
            if unsafe { libc::mkdirat(parent.as_raw_fd(), leaf.as_ptr(), 0o700) } != 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::AlreadyExists { return Err(err); }
            }
            at(parent, leaf, DIR_FLAGS)
        }
        other => other,
    }
}

fn base_dir(base: &Path, create: bool) -> Result<File> {
    if base.as_os_str().is_empty() { bail!("installation root was not specified"); }
    let parts = components(base, true)?;
    if parts.is_empty() { bail!("installation root must name a directory below / or the current directory"); }
    let mut current = std::fs::OpenOptions::new().read(true)
        .custom_flags(DIR_FLAGS).open(if base.is_absolute() { "/" } else { "." })?;
    for (i, part) in parts.iter().enumerate() {
        current = directory(&current, part, create && i + 1 == parts.len())
            .with_context(|| format!("open installation directory {}", base.display()))?;
    }
    Ok(current)
}

fn identity(meta: &Metadata) -> (u64, u64) { (meta.dev(), meta.ino()) }

fn validate(file: &File, kind: Kind) -> Result<Metadata> {
    let meta = file.metadata()?;
    match kind {
        Kind::Dir if meta.is_dir() => Ok(meta),
        Kind::File if meta.is_file() && meta.nlink() == 1 => Ok(meta),
        _ => bail!("expected a real directory or a uniquely linked regular file"),
    }
}

fn inspect(base: &File, rel: &[CString], kind: Kind, create: bool) -> Result<Option<File>> {
    let Some((leaf, ancestors)) = rel.split_last() else {
        if kind != Kind::Dir { bail!("installation root is not a file"); }
        return Ok(Some(base.try_clone()?));
    };
    let mut parent = base.try_clone()?;
    for piece in ancestors {
        match directory(&parent, piece, false) {
            Ok(next) => parent = next,
            Err(error) if error.kind() == io::ErrorKind::NotFound && kind == Kind::File => return Ok(None),
            Err(error) => return Err(error.into()),
        }
    }
    let opened = match kind {
        Kind::Dir => directory(&parent, leaf, create),
        Kind::File => at(&parent, leaf, FILE_FLAGS),
    };
    match opened {
        Ok(file) => { validate(&file, kind)?; Ok(Some(file)) }
        Err(error) if error.kind() == io::ErrorKind::NotFound && kind == Kind::File => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn writable_attributes(opened: File, kind: Kind) -> Result<File> {
    #[cfg(target_os = "linux")]
    if kind == Kind::File {
        // O_PATH was checked before opening any data-bearing descriptor.
        // On Linux this reopens the same object, not the original name.
        let expected = identity(&validate(&opened, kind)?);
        let reopened = File::open(format!("/proc/self/fd/{}", opened.as_raw_fd()))?;
        if identity(&validate(&reopened, kind)?) != expected {
            bail!("installation object changed while opening its attributes");
        }
        return Ok(reopened);
    }
    let _ = kind;
    Ok(opened)
}

fn observe(
    base: &File, rel: &[CString], kind: Kind, expected: (u64, u64),
) -> Result<Metadata> {
    let reopened = inspect(base, rel, kind, false)?.context("installed object disappeared")?;
    let meta = validate(&reopened, kind)?;
    if identity(&meta) != expected { bail!("installation object changed"); }
    Ok(meta)
}

pub(super) fn apply(base: &Path, layout: &[Item], names: &dyn Names) -> Result<Vec<Problem>> {
    let opened = base_dir(base, layout.iter().any(|i| i.path.is_empty() && i.kind == Kind::Dir))?;
    let base_id = identity(&opened.metadata()?);
    let mut missing = vec![];
    let mut changed = Vec::new();
    for item in layout {
        let run = || -> Result<_> {
            let rel = components(Path::new(&item.path), false)?;
            if rel.is_empty() && !item.path.is_empty() { bail!("empty relative installation component"); }
            let Some(node) = inspect(&opened, &rel, item.kind, true)? else { return Ok(None); };
            let (Some(uid), Some(gid)) = (names.uid(item.owner), names.gid(item.group)) else {
                bail!("no such system user or group: {} / {}", item.owner, item.group);
            };
            let file = writable_attributes(node, item.kind)?;
            let before = validate(&file, item.kind)?;
            let id = identity(&before);
            observe(&opened, &rel, item.kind, id)?;
            if (before.uid(), before.gid()) != (uid, gid)
                && unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0
            {
                return Err(io::Error::last_os_error()).context("set owner of opened installation object");
            }
            file.set_permissions(Permissions::from_mode(item.mode))?;
            Ok(Some((rel, id, uid, gid)))
        };
        match run().with_context(|| format!("apply layout at {}", base.join(&item.path).display()))? {
            Some((rel, id, uid, gid)) => changed.push((item, rel, id, uid, gid)),
            None if item.required => missing.push(Problem::Missing(item.path.clone())),
            None => (),
        }
    }
    if identity(&base_dir(base, false)?.metadata()?) != base_id {
        bail!("installation root changed while setting permissions");
    }
    for (item, rel, id, uid, gid) in changed {
        let meta = observe(&opened, &rel, item.kind, id)
            .with_context(|| format!("recheck installed layout entry {}", item.path))?;
        if (meta.uid(), meta.gid(), meta.mode() & 0o7777) != (uid, gid, item.mode) {
            bail!("installation attributes changed for {}", item.path);
        }
    }
    if identity(&base_dir(base, false)?.metadata()?) != base_id {
        bail!("installation root changed during final recheck");
    }
    Ok(missing)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    struct Current;
    impl Names for Current {
        fn uid(&self, _: &str) -> Option<u32> { Some(unsafe { libc::geteuid() }) }
        fn gid(&self, _: &str) -> Option<u32> { Some(unsafe { libc::getegid() }) }
    }
    fn item(path: &str, kind: Kind, mode: u32) -> Item {
        Item { path: path.into(), kind, owner: "fixture", group: "fixture", mode, required: true, why: "synthetic" }
    }
    fn mode(path: &Path) -> u32 { fs::symlink_metadata(path).unwrap().mode() & 0o7777 }

    #[test]
    fn layout_apply_opens_real_tree_and_reports_uncreated_files() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("state");
        let table = [item("", Kind::Dir, 0o755), item("role", Kind::Dir, 0o700),
            item("role/present", Kind::File, 0o640), item("role/missing", Kind::File, 0o600)];
        let missing = apply(&base, &table, &Current).unwrap();
        assert_eq!(missing.len(), 2);
        let file = base.join("role/present");
        fs::write(&file, b"artificial").unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
        for _ in 0..2 {
            assert_eq!(apply(&base, &table, &Current).unwrap(), [Problem::Missing("role/missing".into())]);
            assert_eq!((mode(&base), mode(&base.join("role")), mode(&file)), (0o755, 0o700, 0o640));
            assert_eq!(fs::read(&file).unwrap(), b"artificial");
        }
    }

    #[test]
    fn layout_apply_declines_noncanonical_links_without_mutating_fixture_referents() {
        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("second");
        fs::create_dir(&outside).unwrap();
        let preserved = outside.join("data");
        fs::write(&preserved, b"preserve").unwrap();
        fs::set_permissions(&preserved, Permissions::from_mode(0o644)).unwrap();
        let base = temp.path().join("state");
        fs::create_dir(&base).unwrap();
        symlink(&outside, base.join("linked-dir")).unwrap();
        symlink(&preserved, base.join("linked-file")).unwrap();
        fs::hard_link(&preserved, base.join("alias")).unwrap();
        let outer_alias = temp.path().join("outer-alias");
        symlink(&base, &outer_alias).unwrap();
        for path in ["linked-dir/data", "linked-file", "alias", "../second/data"] {
            assert!(apply(&base, &[item(path, Kind::File, 0o600)], &Current).is_err());
            assert_eq!(mode(&preserved), 0o644);
            assert_eq!(fs::read(&preserved).unwrap(), b"preserve");
        }
        assert!(apply(&outer_alias, &[item("", Kind::Dir, 0o700)], &Current).is_err());
        assert!(apply(Path::new("/"), &[item("", Kind::Dir, 0o700)], &Current).is_err());
    }

    #[test]
    fn layout_apply_recheck_declines_a_different_identity() {
        let temp = tempfile::tempdir().unwrap();
        let base = base_dir(temp.path(), false).unwrap();
        let target = temp.path().join("record");
        let moved = temp.path().join("record.saved");
        fs::write(&target, b"initial").unwrap();
        let path = components(Path::new("record"), false).unwrap();
        let opened = writable_attributes(inspect(&base, &path, Kind::File, false).unwrap().unwrap(), Kind::File).unwrap();
        let id = identity(&opened.metadata().unwrap());
        fs::rename(&target, &moved).unwrap();
        fs::write(&target, b"other").unwrap();
        assert!(observe(&base, &path, Kind::File, id).is_err());
        assert_eq!(identity(&opened.metadata().unwrap()), id);
        assert_eq!(fs::read(&moved).unwrap(), b"initial");
        assert_eq!(fs::read(&target).unwrap(), b"other");
    }
}
