//! Memory, names and call stacks of another process.

use std::{
    ffi::{OsStr, OsString, c_void},
    fs::File,
    io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
    ptr,
};

use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_NAME_NORMALIZED, GetFileInformationByHandle,
        GetFinalPathNameByHandleW,
    },
    System::{
        Diagnostics::Debug::{
            AddrModeFlat, FlushInstructionCache, ReadProcessMemory, STACKFRAME64, SYMBOL_INFOW,
            SYMOPT_DEFERRED_LOADS, SYMOPT_FAIL_CRITICAL_ERRORS, SYMOPT_NO_PROMPTS, SYMOPT_UNDNAME,
            StackWalk64, SymCleanup, SymFromAddrW, SymFunctionTableAccess64, SymGetModuleBase64,
            SymInitializeW, SymLoadModuleExW, SymSetOptions, SymUnloadModule64, WriteProcessMemory,
        },
        SystemInformation::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386},
    },
};

use super::registers::Registers;

const PAGE: u64 = 4096;
const LONGEST_NAME: usize = 512;

pub fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

/// A process that this thread debugs.
pub struct Process {
    pub handle: HANDLE,
    pub id: u32,
    /// 32 or 64.
    pub bits: u8,
    has_names: bool,
}

impl Process {
    /// `folder` is where to look for debug information, besides the folder of each module.
    pub fn new(handle: HANDLE, id: u32, bits: u8, folder: &Path) -> Self {
        // Nothing is ever downloaded, because there is always a path to search.
        let path = wide(folder.as_os_str());
        // SAFETY: the handle is valid until the process has ended, and the path ends with a zero.
        let has_names = unsafe {
            SymSetOptions(
                SYMOPT_UNDNAME
                    | SYMOPT_DEFERRED_LOADS
                    | SYMOPT_FAIL_CRITICAL_ERRORS
                    | SYMOPT_NO_PROMPTS,
            );
            SymInitializeW(handle, path.as_ptr(), 0) != 0
        };
        Self {
            handle,
            id,
            bits,
            has_names,
        }
    }

    pub fn pointer_size(&self) -> usize {
        usize::from(self.bits / 8)
    }

    /// Reads until something cannot be read. Returns how much that was.
    pub fn read(&self, address: u64, into: &mut [u8]) -> usize {
        let mut done = 0;
        while done < into.len() {
            let from = address.wrapping_add(done as u64);
            // One page at a time, because the next one may not exist.
            let count = (into.len() - done).min((PAGE - from % PAGE) as usize);
            let mut read = 0;
            // SAFETY: there is room for this many bytes.
            let read_it = unsafe {
                ReadProcessMemory(
                    self.handle,
                    from as *const c_void,
                    into[done..].as_mut_ptr().cast(),
                    count,
                    &mut read,
                )
            };
            if read_it == 0 {
                break;
            }
            done += count;
        }
        done
    }

    pub fn number(&self, address: u64, size: usize) -> Option<u64> {
        let mut bytes = [0; 8];
        (self.read(address, &mut bytes[..size]) == size).then(|| u64::from_le_bytes(bytes))
    }

    pub fn write(&self, address: u64, bytes: &[u8]) -> io::Result<()> {
        // SAFETY: the bytes are ours, and Windows checks the address.
        unsafe {
            let done = WriteProcessMemory(
                self.handle,
                address as *const c_void,
                bytes.as_ptr().cast(),
                bytes.len(),
                ptr::null_mut(),
            );
            if done == 0 {
                return Err(io::Error::last_os_error());
            }
            FlushInstructionCache(self.handle, address as *const c_void, bytes.len());
        }
        Ok(())
    }

    /// The size and the entry point of the module at an address, from its headers.
    pub fn headers(&self, base: u64) -> Option<(u64, u64)> {
        let header = base + self.number(base + 0x3c, 4)?;
        let size = self.number(header + 0x50, 4)?;
        let entry = self.number(header + 0x28, 4)?;
        Some((size, entry))
    }

    pub fn module_loaded(&self, file: Option<&Path>, base: u64, size: u64) {
        let Some(file) = file.filter(|_| self.has_names) else {
            return;
        };
        let file = wide(file.as_os_str());
        // SAFETY: the path ends with a zero. Without names, addresses are shown instead.
        unsafe {
            SymLoadModuleExW(
                self.handle,
                ptr::null_mut(),
                file.as_ptr(),
                ptr::null(),
                base,
                size as u32,
                ptr::null(),
                0,
            );
        }
    }

    pub fn module_unloaded(&self, base: u64) {
        // SAFETY: it does nothing if there is no such module.
        unsafe { SymUnloadModule64(self.handle, base) };
    }

    /// The name before an address, and how far behind it the address is.
    pub fn name(&self, address: u64) -> Option<(String, u64)> {
        #[repr(C)]
        struct Named {
            info: SYMBOL_INFOW,
            rest: [u16; LONGEST_NAME],
        }
        if !self.has_names {
            return None;
        }
        // SAFETY: these are plain numbers, for which zero is fine.
        let mut named: Named = unsafe { std::mem::zeroed() };
        named.info.SizeOfStruct = size_of::<SYMBOL_INFOW>() as u32;
        named.info.MaxNameLen = LONGEST_NAME as u32;
        let mut behind = 0;
        // SAFETY: there is room for a name of this length behind the first character.
        let name = unsafe {
            let info = (&raw mut named).cast::<SYMBOL_INFOW>();
            if SymFromAddrW(self.handle, address, &mut behind, info) == 0 {
                return None;
            }
            let length = (named.info.NameLen as usize).min(LONGEST_NAME);
            let first = (&raw const named)
                .cast::<u8>()
                .add(std::mem::offset_of!(SYMBOL_INFOW, Name));
            std::slice::from_raw_parts(first.cast::<u16>(), length)
        };
        Some((String::from_utf16_lossy(name), behind))
    }

    /// The addresses that functions return to, the innermost first, with the top of the stack for
    /// each. The first one is where the thread is now.
    pub fn calls(&self, thread: HANDLE, registers: &Registers, most: usize) -> Vec<(u64, u64)> {
        let mut registers = *registers;
        // SAFETY: these are plain numbers, for which zero is fine.
        let mut frame: STACKFRAME64 = unsafe { std::mem::zeroed() };
        for (place, offset) in [
            (&mut frame.AddrPC, registers.instruction()),
            (&mut frame.AddrStack, registers.stack()),
            (&mut frame.AddrFrame, registers.frame()),
        ] {
            place.Offset = offset;
            place.Mode = AddrModeFlat;
        }
        let machine = if self.bits == 64 {
            IMAGE_FILE_MACHINE_AMD64
        } else {
            IMAGE_FILE_MACHINE_I386
        };
        let context: *mut c_void = match &mut registers {
            Registers::Wide(context) => (&raw mut context.0).cast(),
            Registers::Narrow(context) => (&raw mut *context).cast(),
        };
        let mut calls = Vec::new();
        while calls.len() < most {
            // SAFETY: the context belongs to this kind of machine, and the thread stands still.
            let more = unsafe {
                StackWalk64(
                    machine.into(),
                    self.handle,
                    thread,
                    &mut frame,
                    context,
                    None,
                    Some(SymFunctionTableAccess64),
                    Some(SymGetModuleBase64),
                    None,
                )
            };
            let place = (frame.AddrPC.Offset, frame.AddrStack.Offset);
            if more == 0 || place.0 == 0 || calls.last() == Some(&place) {
                break;
            }
            calls.push(place);
        }
        if calls.is_empty() {
            calls.push((registers.instruction(), registers.stack()));
        }
        calls
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if self.has_names {
            // SAFETY: it was set up for this handle.
            unsafe { SymCleanup(self.handle) };
        }
    }
}

/// The path of an open file. Closes the file.
pub fn path_of(file: HANDLE) -> Option<PathBuf> {
    if file.is_null() {
        return None;
    }
    let mut path = vec![0; 1024];
    // SAFETY: there is room for as many characters as it says, and nobody else has the handle.
    let length = unsafe {
        let length = GetFinalPathNameByHandleW(
            file,
            path.as_mut_ptr(),
            path.len() as u32,
            FILE_NAME_NORMALIZED,
        ) as usize;
        CloseHandle(file);
        length
    };
    if length == 0 || length > path.len() {
        return None;
    }
    let path = OsString::from_wide(&path[..length]);
    // Windows puts this before exact paths.
    let text = path.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC") => Some(rest.into()),
        _ => Some(path.into()),
    }
}

/// Whether two paths are the same file. Files of Windows itself have more than one path.
pub fn is_same(one: &Path, other: &Path) -> bool {
    let identity = |path: &Path| {
        let file = File::open(path).ok()?;
        // SAFETY: the file is open, and the structure is ours.
        unsafe {
            let mut about: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            let known = GetFileInformationByHandle(file.as_raw_handle(), &mut about) != 0;
            known.then_some((
                about.dwVolumeSerialNumber,
                about.nFileIndexHigh,
                about.nFileIndexLow,
            ))
        }
    };
    match (identity(one), identity(other)) {
        (Some(one), Some(other)) => one == other,
        _ => one.as_os_str().eq_ignore_ascii_case(other.as_os_str()),
    }
}
