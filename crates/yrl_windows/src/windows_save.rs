// Private download staging and a single NTFS, same-volume, no-replace rename.
// All lifetime-critical Win32 handles are owned by this worker, not by the UI.
use std::{
    ffi::{c_void, OsString},
    fs::{self, File, OpenOptions},
    io,
    os::windows::{ffi::{OsStrExt, OsStringExt}, fs::{MetadataExt, OpenOptionsExt}, io::AsRawHandle},
    path::{Path, PathBuf},
    ptr::null_mut,
};

const READ_ATTRIBUTES: u32 = 0x80;
const DELETE: u32 = 0x1_0000;
const SHARE_READ: u32 = 1;
const BACKUP_SEMANTICS: u32 = 0x0200_0000;
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const REPARSE: u32 = 0x400;
const DIRECTORY: u32 = 0x10;
const DRIVE_FIXED: u32 = 3;
const FILE_RENAME_INFO_CLASS: i32 = 3;
const VOLUME_NAME_GUID: u32 = 1;
type Handle = *mut c_void;
#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit_handle: i32,
}
#[repr(C)]
struct Guid { d1: u32, d2: u16, d3: u16, d4: [u8; 8] }
const LOCAL_APP_DATA: Guid = Guid {
    d1: 0xf1b32785, d2: 0x6fba, d3: 0x4fcf,
    d4: [0x9d, 0x55, 0x7b, 0x8e, 0x7f, 0x15, 0x70, 0x91],
};
#[repr(C)]
struct RenameLayout {
    flags: u32, // ReplaceIfExists=0; a DWORD accommodates the SDK union.
    root: Handle,
    name_bytes: u32,
    name: [u16; 1],
}
#[repr(C)]
struct ByHandleInfo {
    before_links: [u32; 10],
    links: u32,
    index: [u32; 2],
}

#[link(name = "kernel32")]
extern "system" {
    fn GetFinalPathNameByHandleW(h: Handle, path: *mut u16, cap: u32, flags: u32) -> u32;
    fn GetVolumeInformationByHandleW(h: Handle, volume: *mut u16, vol_len: u32, serial: *mut u32,
        max_component: *mut u32, flags: *mut u32, fs: *mut u16, fs_len: u32) -> i32;
    fn GetDriveTypeW(root: *const u16) -> u32;
    fn GetFileInformationByHandle(h: Handle, out: *mut ByHandleInfo) -> i32;
    fn CreateDirectoryW(path: *const u16, attrs: *const SecurityAttributes) -> i32;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
    fn SetFileInformationByHandle(h: Handle, class: i32, buf: *const c_void, len: u32) -> i32;
}
#[link(name = "shell32")]
extern "system" {
    fn SHGetKnownFolderPath(id: *const Guid, flags: u32, token: Handle, result: *mut *mut u16) -> i32;
}
#[link(name = "ole32")]
extern "system" {
    fn CoCreateGuid(guid: *mut Guid) -> i32;
    fn CoTaskMemFree(mem: *mut c_void);
}
#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl: *const u16, revision: u32,
        descriptor: *mut *mut c_void, size: *mut u32) -> i32;
}

fn invalid() -> io::Error { io::ErrorKind::InvalidInput.into() }
fn wide(p: &Path) -> Vec<u16> { p.as_os_str().encode_wide().chain([0]).collect() }

fn opened_dir(p: &Path) -> io::Result<File> {
    let dir = OpenOptions::new().access_mode(READ_ATTRIBUTES).share_mode(SHARE_READ)
        .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT).open(p)?;
    if dir.metadata()?.file_attributes() & (REPARSE | DIRECTORY) != DIRECTORY {
        return Err(invalid());
    }
    Ok(dir)
}

fn final_path(dir: &File) -> io::Result<OsString> {
    let mut buffer = [0u16; 1024];
    let n = unsafe { GetFinalPathNameByHandleW(dir.as_raw_handle(), buffer.as_mut_ptr(),
        buffer.len() as u32, VOLUME_NAME_GUID) } as usize;
    if n == 0 { return Err(io::Error::last_os_error()); }
    if n >= buffer.len() { return Err(invalid()); }
    Ok(OsString::from_wide(&buffer[..n]))
}

fn ntfs_volume(dir: &File, name: &Path) -> io::Result<()> {
    let mut fs = [0u16; 16];
    if unsafe { GetDriveTypeW(wide(name).as_ptr()) } != DRIVE_FIXED ||
        unsafe { GetVolumeInformationByHandleW(dir.as_raw_handle(), null_mut(), 0, null_mut(),
            null_mut(), null_mut(), fs.as_mut_ptr(), fs.len() as u32) } == 0 ||
        fs[..5] != [78, 84, 70, 83, 0] {
        return Err(invalid());
    }
    Ok(())
}

struct PinnedDirectory {
    volume: PathBuf,
    path: PathBuf,
    _handles: Vec<File>,
}
impl PinnedDirectory {
    fn open(dos: &str) -> io::Result<Self> {
        // AppData comes from the OS API, but still apply the same lexical gate.
        super::windows_save_path::split(&format!("{}\\probe", dos.trim_end_matches('\\')))
            .ok_or_else(invalid)?;
        let root = opened_dir(Path::new(&dos[..3]))?;
        let guid_name = final_path(&root)?;
        let g = guid_name.to_str().ok_or_else(invalid)?;
        let volume_id = g.strip_prefix(r"\\?\Volume{")
            .and_then(|v| v.strip_suffix("}\\")).ok_or_else(invalid)?;
        if volume_id.len() != 36 || !volume_id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() }
        }) { return Err(invalid()); }
        let volume = PathBuf::from(guid_name);
        ntfs_volume(&root, &volume)?;
        let mut path = volume.clone();
        let mut handles = vec![root];
        for component in dos[3..].split('\\').filter(|s| !s.is_empty()) {
            path.push(component);
            let dir = opened_dir(&path)?;
            let canonical = PathBuf::from(final_path(&dir)?);
            if canonical.parent() != Some(path.parent().ok_or_else(invalid)?) {
                return Err(invalid());
            }
            path = canonical;
            handles.push(dir);
        }
        Ok(Self { volume, path, _handles: handles })
    }
}

fn local_app_data() -> io::Result<String> {
    let mut p: *mut u16 = null_mut();
    let result = unsafe { SHGetKnownFolderPath(&LOCAL_APP_DATA, 0, null_mut(), &mut p) };
    if p.is_null() { return Err(invalid()); }
    let value = (|| {
        if result < 0 { return Err(invalid()); }
        for len in 0..=240 {
            if unsafe { *p.add(len) } == 0 {
                return String::from_utf16(unsafe { std::slice::from_raw_parts(p, len) })
                    .map_err(|_| invalid());
            }
        }
        Err(invalid())
    })();
    unsafe { CoTaskMemFree(p.cast()) };
    value
}

fn new_name() -> io::Result<String> {
    let mut id = Guid { d1: 0, d2: 0, d3: 0, d4: [0; 8] };
    if unsafe { CoCreateGuid(&mut id) } < 0 { return Err(invalid()); }
    let tail: String = id.d4.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("YRL-stage-{:08x}{:04x}{:04x}{tail}", id.d1, id.d2, id.d3))
}

fn create_private(p: &Path) -> io::Result<()> {
    // Protected inherited DACL for the creator-owner, SYSTEM and local admins.
    // The part file keeps this conservative DACL across a same-volume rename.
    let sddl: Vec<u16> = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        .encode_utf16().chain([0]).collect();
    let mut d = null_mut();
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut d, null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let attrs = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32, descriptor: d, inherit_handle: 0,
    };
    let ok = unsafe { CreateDirectoryW(wide(p).as_ptr(), &attrs) };
    let e = if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) };
    unsafe { LocalFree(d) };
    e
}

pub(super) struct PrivateSave {
    root: PathBuf,
    payload: PathBuf,
    stage: Option<File>,
    target: PathBuf,
    _source_parent: PinnedDirectory,
    _target_parent: PinnedDirectory,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SaveError { UnsafeLocation, Exists, Disk }

impl PrivateSave {
    pub(super) fn prepare(user_path: &str) -> Result<Self, SaveError> {
        let (parent, leaf) = super::windows_save_path::split(user_path).ok_or(SaveError::UnsafeLocation)?;
        let dest = PinnedDirectory::open(parent).map_err(|_| SaveError::UnsafeLocation)?;
        let source = PinnedDirectory::open(&local_app_data().map_err(|_| SaveError::UnsafeLocation)?)
            .map_err(|_| SaveError::UnsafeLocation)?;
        if source.volume != dest.volume {
            return Err(SaveError::UnsafeLocation);
        }
        let root = source.path.join(new_name().map_err(|_| SaveError::Disk)?);
        create_private(&root).map_err(|_| SaveError::Disk)?;
        let stage = match opened_dir(&root) {
            Ok(dir) => dir,
            Err(_) => { let _ = fs::remove_dir(&root); return Err(SaveError::Disk); }
        };
        Ok(Self {
            payload: root.join("payload"), root, stage: Some(stage), target: dest.path.join(leaf),
            _source_parent: source, _target_parent: dest,
        })
    }

    pub(super) fn payload(&self) -> &Path { &self.payload }

    pub(super) fn publish(&self) -> Result<(), SaveError> {
        let f = OpenOptions::new().access_mode(DELETE | READ_ATTRIBUTES).share_mode(SHARE_READ)
            .custom_flags(OPEN_REPARSE_POINT).open(&self.payload).map_err(|_| SaveError::Disk)?;
        let mut info = ByHandleInfo { before_links: [0; 10], links: 0, index: [0; 2] };
        if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) } == 0 ||
            info.links != 1 || info.before_links[0] & (DIRECTORY | REPARSE) != 0 {
            return Err(SaveError::Disk);
        }
        let dest = wide(&self.target);
        let offset = std::mem::offset_of!(RenameLayout, name);
        let num_bytes = offset + dest.len() * 2;
        let mut buf = vec![0usize; num_bytes.div_ceil(std::mem::size_of::<usize>())];
        let raw: *mut u8 = buf.as_mut_ptr().cast();
        unsafe {
            // Aligned, zeroed variable-sized object; root=NULL, replace=false.
            raw.add(std::mem::offset_of!(RenameLayout, name_bytes)).cast::<u32>()
                .write(((dest.len() - 1) * 2) as u32);
            std::ptr::copy_nonoverlapping(dest.as_ptr(), raw.add(offset).cast(), dest.len());
            if SetFileInformationByHandle(f.as_raw_handle(), FILE_RENAME_INFO_CLASS, raw.cast(), num_bytes as u32) == 0 {
                match io::Error::last_os_error().raw_os_error() {
                    Some(80 | 183) => return Err(SaveError::Exists),
                    _ => return Err(SaveError::Disk),
                }
            }
        }
        Ok(())
    }
}

impl Drop for PrivateSave {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.payload);
        let _ = fs::remove_file(self.root.join("payload.yrl-part"));
        drop(self.stage.take());
        let _ = fs::remove_dir(&self.root);
    }
}
