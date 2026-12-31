// Linux systemd v252–v255 only. See src/shared/creds-util.h and src/systemd/sd-id128.h.
// The private ABI changed in v256.
use std::{
    ffi::{c_char, c_void},
    fs::{self, File},
    io::Read,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    ptr,
    time::SystemTime,
};

use base64::prelude::*;
use dlopen2::raw::Library;
use goblin::elf::{Elf, sym::STB_GLOBAL};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, error::SystemdError};

#[repr(C)]
union Id128 {
    bytes: [u8; 16],
    words: [u64; 2],
}

// CRED_AES256_GCM_BY_HOST, equivalent to --with-key=host.
// see https://github.com/systemd/systemd/blob/0839b600ee75c1f0bf2412f457565cb8389e9060/src/shared/creds-util.h#L84
const HOST: [u8; 16] = [
    0x5a, 0x1c, 0x6a, 0x86, 0xdf, 0x9d, 0x40, 0x96, 0xb1, 0xd5, 0xa6, 0x5e, 0x08, 0x62, 0xf1, 0x9a,
];

type Encrypt = unsafe extern "C" fn(
    Id128,
    *const c_char,
    u64,
    u64,
    *const c_char,
    u32,
    *const c_char,
    u32,
    *const c_void,
    usize,
    *mut *mut c_void,
    *mut usize,
) -> i32;
type Decrypt = unsafe extern "C" fn(
    *const c_char,
    u64,
    *const c_char,
    *const c_char,
    *const c_void,
    usize,
    *mut *mut c_void,
    *mut usize,
) -> i32;

const ENCRYPT: &str = "encrypt_credential_and_warn";
const DECRYPT: &str = "decrypt_credential_and_warn";

fn check_abi(bytes: &[u8]) -> Result<(), Error> {
    let elf = Elf::parse(bytes).map_err(|_| SystemdError::UnsupportedLibrary)?;
    // SD_SHARED is also used by incompatible releases. The dynamic symbol
    // table identifies functions but does not encode their C parameter types.
    if !matches!(
        elf.soname,
        Some(
            "libsystemd-shared-252.so"
                | "libsystemd-shared-253.so"
                | "libsystemd-shared-254.so"
                | "libsystemd-shared-255.so"
        )
    ) {
        return Err(SystemdError::UnsupportedLibrary.into());
    }
    for name in [ENCRYPT, DECRYPT] {
        if !elf.dynsyms.iter().any(|sym| {
            sym.is_function()
                && sym.st_bind() == STB_GLOBAL
                && sym.st_shndx != 0
                && elf.dynstrtab.get_at(sym.st_name) == Some(name)
        }) {
            return Err(SystemdError::MissingSymbol(name).into());
        }
    }
    Ok(())
}

fn library() -> Result<Library, Error> {
    let mut found = None;
    for dir in [
        #[cfg(target_arch = "x86_64")]
        "/usr/lib/x86_64-linux-gnu/systemd",
        #[cfg(target_arch = "aarch64")]
        "/usr/lib/aarch64-linux-gnu/systemd",
        "/usr/lib64/systemd",
        "/usr/lib/systemd",
    ] {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with("libsystemd-shared-") || !name.ends_with(".so") {
                continue;
            }
            if found.is_some() {
                return Err(SystemdError::AmbiguousLibrary.into());
            }
            found = Some(entry.path());
        }
    }
    let path = found.ok_or(SystemdError::MissingLibrary)?;
    if !rustix::process::geteuid().is_root() {
        return Err(SystemdError::RootRequired.into());
    }
    let mut file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(SystemdError::UntrustedLibrary.into());
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    check_abi(&bytes)?;
    // Load the same inode we checked, even during a package upgrade.
    Ok(Library::open_with_flags(
        format!("/proc/self/fd/{}", file.as_raw_fd()),
        Some(libc::RTLD_NOW | libc::RTLD_LOCAL),
    )
    .map_err(|_| SystemdError::UnsupportedLibrary)?)
}

pub(super) fn encrypt(seed: &[u8; 32]) -> Result<String, Error> {
    let blob = transform(seed, true)?;
    Ok(BASE64_STANDARD.encode(&*blob))
}

pub(super) fn decrypt(blob: &str, seed: &mut [u8; 32]) -> Result<(), Error> {
    let bytes = BASE64_STANDARD
        .decode(blob)
        .map_err(|_| SystemdError::InvalidCredential)?;
    if !bytes.starts_with(&HOST) {
        return Err(SystemdError::ExpectedHostCredential.into());
    }
    let data = transform(&bytes, false)?;
    if data.len() != seed.len() {
        return Err(SystemdError::InvalidSecret.into());
    }
    seed.copy_from_slice(&data);
    Ok(())
}

#[allow(unsafe_code)]
fn transform(input: &[u8], encrypt: bool) -> Result<Zeroizing<Vec<u8>>, Error> {
    let lib = library()?;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(Error::internal)?
        .as_micros()
        .try_into()
        .map_err(Error::internal)?;
    let name = c"root-secret.cred".as_ptr();
    let mut output = ptr::null_mut();
    let mut len = 0;
    // SAFETY: These types match the checked systemd 252–255 headers.
    // The name and input live through the call. Null TPM arguments select no device.
    let status = unsafe {
        if encrypt {
            let run: Encrypt = lib
                .symbol(ENCRYPT)
                .map_err(|_| SystemdError::MissingSymbol(ENCRYPT))?;
            run(
                Id128 { bytes: HOST },
                name,
                now,
                u64::MAX,
                ptr::null(),
                0,
                ptr::null(),
                0,
                input.as_ptr().cast(),
                input.len(),
                &mut output,
                &mut len,
            )
        } else {
            let run: Decrypt = lib
                .symbol(DECRYPT)
                .map_err(|_| SystemdError::MissingSymbol(DECRYPT))?;
            run(
                name,
                now,
                ptr::null(),
                ptr::null(),
                input.as_ptr().cast(),
                input.len(),
                &mut output,
                &mut len,
            )
        }
    };
    if status < 0 || output.is_null() {
        return Err(SystemdError::HostOperationFailed.into());
    }
    // SAFETY: On success systemd transfers a malloc-owned buffer of len bytes.
    let bytes = unsafe { std::slice::from_raw_parts_mut(output.cast::<u8>(), len) };
    let result = Zeroizing::new(bytes.to_vec());
    bytes.zeroize();
    unsafe { libc::free(output) };
    Ok(result)
}
