//! Directory batches on NTFS. Every query uses a directory handle opened
//! without following its reparse point or recalling offline contents.
use super::{ATTR_REMOTE_CONTENT, ATTR_REPARSE, Entry, EntryData, FileIdentity, NodeIssue};
use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
    io,
    mem::{offset_of, size_of},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
        io::AsRawHandle,
    },
    path::Path,
    ptr,
    time::{Duration, SystemTime},
};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_FILES, HANDLE},
    Storage::FileSystem::{
        FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_SPARSE_FILE,
        FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_NO_RECALL,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_EXTD_DIR_INFO, FILE_ID_INFO, FILE_LIST_DIRECTORY,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FileAttributeTagInfo, FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo, FileIdInfo,
        GetFileInformationByHandleEx, GetFinalPathNameByHandleW, GetVolumeInformationByHandleW,
    },
};

const SYMLINK_TAG: u32 = 0xa000_000c;
const DIRECTORY_BUFFER: usize = 64 * 1024;
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

fn query<T>(h: HANDLE, class: i32, out: &mut T) -> io::Result<()> {
    // The caller pairs each class with its fixed-size Windows record.
    let ok = unsafe {
        GetFileInformationByHandleEx(h, class, (out as *mut T).cast(), size_of::<T>() as u32)
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn check_opened_path(h: HANDLE, path: &Path) -> io::Result<()> {
    let mut buffer = vec![0u16; 768];
    let mut length =
        unsafe { GetFinalPathNameByHandleW(h, buffer.as_mut_ptr(), buffer.len() as u32, 0) };
    if length >= buffer.len() as u32 && length <= 32_767 {
        buffer.resize(length as usize + 1, 0);
        length =
            unsafe { GetFinalPathNameByHandleW(h, buffer.as_mut_ptr(), buffer.len() as u32, 0) };
    }
    if length == 0 || length >= buffer.len() as u32 {
        return Err(io::Error::last_os_error());
    }
    let names = |name: &[u16]| {
        let name = name.strip_prefix(&[92, 92, 63, 92]).unwrap_or(name);
        let end = name.iter().rposition(|&n| n != 92).map_or(0, |i| i + 1);
        OsString::from_wide(&name[..end])
    };
    let actual = names(&buffer[..length as usize]);
    let requested: Vec<_> = path.as_os_str().encode_wide().collect();
    if actual.eq_ignore_ascii_case(names(&requested)) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "directory path redirected",
        ))
    }
}

fn open_directory(path: &Path) -> io::Result<(File, u64)> {
    let file = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL,
        )
        .open(path)?;
    let handle = file.as_raw_handle();
    let mut attrs = FILE_ATTRIBUTE_TAG_INFO::default();
    query(handle, FileAttributeTagInfo, &mut attrs)?;
    if attrs.FileAttributes & (ATTR_REPARSE | ATTR_REMOTE_CONTENT) != 0
        || attrs.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "reparse/offline/non-directory handle",
        ));
    }
    check_opened_path(handle, path)?;
    let mut identity = FILE_ID_INFO::default();
    query(handle, FileIdInfo, &mut identity)?;
    Ok((file, identity.VolumeSerialNumber))
}

pub(super) fn ntfs_volume(path: &Path) -> Option<u64> {
    let (file, volume) = open_directory(path).ok()?;
    let mut name = [0u16; 32];
    // Get the file system of the verified directory handle, not a guessed mount.
    let found = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    (found != 0 && name[..5] == [78, 84, 70, 83, 0]).then_some(volume)
}

fn system_time(value: i64) -> Option<SystemTime> {
    let ticks = u64::try_from(value)
        .ok()?
        .checked_sub(FILETIME_UNIX_EPOCH)?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::new(
        ticks / 10_000_000,
        (ticks % 10_000_000) as u32 * 100,
    ))
}

pub(super) struct Directory {
    handle: File,
    volume: u64,
    buffer: Box<[u64]>,
    offset: Option<usize>,
    done: bool,
}

impl Directory {
    pub(super) fn open(path: &Path, expected_volume: u64) -> io::Result<Option<Self>> {
        let (handle, volume) = open_directory(path)?;
        if volume != expected_volume {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "directory mounted on a different volume",
            ));
        }
        let mut dir = Self {
            handle,
            volume,
            buffer: vec![0u64; DIRECTORY_BUFFER / size_of::<u64>()].into_boxed_slice(),
            offset: None,
            done: false,
        };
        match dir.read(FileIdExtdDirectoryRestartInfo) {
            Ok(()) => Ok(Some(dir)),
            Err(e) if matches!(e.raw_os_error(), Some(1 | 50 | 87)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn read(&mut self, class: i32) -> io::Result<()> {
        // Win32 fills linked variable-length records aligned in an initialized
        // buffer. A subsequent read starts where the directory handle left off.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                self.handle.as_raw_handle(),
                class,
                self.buffer.as_mut_ptr().cast(),
                DIRECTORY_BUFFER as u32,
            )
        };
        if ok != 0 {
            self.offset = Some(0);
            return Ok(());
        }
        let error = io::Error::last_os_error();
        self.done = true;
        if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
            Ok(())
        } else {
            Err(error)
        }
    }

    fn parse_record(&mut self, offset: usize) -> io::Result<Option<Entry>> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid directory record");
        if offset + size_of::<FILE_ID_EXTD_DIR_INFO>() > DIRECTORY_BUFFER {
            return Err(invalid());
        }
        let base = self.buffer.as_ptr().cast::<u8>();
        // The initialized allocation lives for the entire parse. The validated
        // offsets below allow copies from the record and its UTF-16 tail.
        let info = unsafe {
            base.add(offset)
                .cast::<FILE_ID_EXTD_DIR_INFO>()
                .read_unaligned()
        };
        let name_offset = offset + offset_of!(FILE_ID_EXTD_DIR_INFO, FileName);
        let name_size = info.FileNameLength as usize;
        let mut record_end = DIRECTORY_BUFFER;
        self.offset = None;
        if info.NextEntryOffset != 0 {
            record_end = offset + info.NextEntryOffset as usize;
            if record_end > DIRECTORY_BUFFER
                || record_end <= name_offset
                || !record_end.is_multiple_of(8)
            {
                return Err(invalid());
            }
            self.offset = Some(record_end);
        }
        if name_size == 0 || !name_size.is_multiple_of(2) || name_offset + name_size > record_end {
            return Err(invalid());
        }
        let wide = unsafe {
            std::slice::from_raw_parts(base.add(name_offset).cast::<u16>(), name_size / 2)
        };
        if wide == [46] || wide == [46, 46] {
            return Ok(None);
        }
        if wide.iter().any(|&code| matches!(code, 0 | 47 | 92)) {
            return Err(invalid());
        }
        let name = OsString::from_wide(wide);
        let attributes = info.FileAttributes;
        let folder = attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        let issue = if attributes & ATTR_REMOTE_CONTENT != 0 {
            Some(NodeIssue::Offline)
        } else if attributes & ATTR_REPARSE != 0 {
            Some(if info.ReparsePointTag == SYMLINK_TAG {
                NodeIssue::Symlink
            } else {
                NodeIssue::Reparse
            })
        } else {
            None
        };
        let id: FileIdentity = (self.volume, u128::from_le_bytes(info.FileId.Identifier));
        let special = attributes & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED) != 0;
        let evidence =
            (id.1 != 0 && !special).then(|| (id, u64::try_from(info.AllocationSize).ok()));
        Ok(Some(Entry {
            name,
            folder_hint: folder,
            data: Ok(EntryData {
                folder,
                file: !folder,
                attributes,
                issue,
                length: u64::try_from(info.EndOfFile).unwrap_or(0),
                created: system_time(info.CreationTime),
                modified: system_time(info.LastWriteTime),
                evidence,
            }),
        }))
    }
}

impl Iterator for Directory {
    type Item = io::Result<Entry>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.done {
            let offset = match self.offset {
                Some(offset) => offset,
                None => {
                    if let Err(error) = self.read(FileIdExtdDirectoryInfo) {
                        return Some(Err(error));
                    }
                    continue;
                }
            };
            match self.parse_record(offset) {
                Ok(Some(entry)) => return Some(Ok(entry)),
                Ok(None) => {}
                Err(error) => {
                    self.done = true;
                    return Some(Err(error));
                }
            }
        }
        None
    }
}
