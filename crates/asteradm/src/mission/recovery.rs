use std::{fs::File, os::unix::fs::MetadataExt};

use rustix::fs::{AtFlags, Mode, OFlags, openat, unlinkat};
#[cfg(any(target_os = "linux", test))]
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::store::Ledger;
use crate::Error;

const FLAGS: OFlags = OFlags::CLOEXEC
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

pub(super) struct Pending(File);

impl Pending {
    pub(super) fn open(authority: &File) -> Result<Option<Self>, Error> {
        let dir = match openat(
            authority,
            "pending",
            FLAGS | OFlags::DIRECTORY | OFlags::RDONLY,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let meta = dir.metadata()?;
        if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o7777 != 0o700 {
            return Err(Error::InsecureDirectory);
        }
        Ok(Some(Self(dir)))
    }

    pub(super) fn check_export_directory(authority: &File, output: &File) -> Result<(), Error> {
        if let Some(dir) = Self::open(authority)? {
            let pending = dir.0.metadata()?;
            let target = output.metadata()?;
            if (pending.dev(), pending.ino()) == (target.dev(), target.ino()) {
                return Err(Error::ReservedDirectory);
            }
        }
        Ok(())
    }

    pub(super) fn file(&self, serial: Uuid) -> Result<Option<File>, Error> {
        let file = match openat(
            &self.0,
            format!("{serial}.cred"),
            FLAGS | OFlags::RDONLY,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o7777 != 0o600
        {
            return Err(Error::InsecureRecovery);
        }
        Ok(Some(file))
    }

    pub(super) fn remove(&self, serial: Uuid) -> Result<bool, Error> {
        if self.file(serial)?.is_none() {
            return Ok(false);
        }
        unlinkat(&self.0, format!("{serial}.cred"), AtFlags::empty())?;
        self.0.sync_all()?;
        Ok(true)
    }

    #[cfg(any(target_os = "linux", test))]
    pub(super) fn save(authority: &File, serial: Uuid, encrypted: &str) -> Result<(), Error> {
        use std::io::Write;
        match rustix::fs::mkdirat(authority, "pending", Mode::from_raw_mode(0o700)) {
            Ok(()) => authority.sync_all()?,
            Err(rustix::io::Errno::EXIST) => (),
            Err(e) => return Err(e.into()),
        }
        let dir = Self::open(authority)?.ok_or(Error::InsecureDirectory)?;
        let mut file = File::from(openat(
            &dir.0,
            format!("{serial}.cred"),
            FLAGS | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            Mode::from_raw_mode(0o600),
        )?);
        file.write_all(encrypted.as_bytes())?;
        file.sync_all()?;
        dir.0.sync_all()?;
        Ok(())
    }
}

pub(super) struct Recovery<'a> {
    pub(super) ledger: &'a Ledger,
    #[cfg(any(target_os = "linux", test))]
    pub(super) systemd: Option<&'a super::systemd::SystemdStorage<'a>>,
}

impl Recovery<'_> {
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn stage(
        &self,
        id: [u8; 32],
        serial: Uuid,
        node: [u8; 32],
        bytes: &[u8],
    ) -> Result<(), Error> {
        if let Some(storage) = self.systemd {
            let encrypted = storage.encrypt(&format!("{serial}.cred"), bytes)?;
            // Bind the exact bytes before the first filesystem write. A crash
            // after sync can then resume without generating a second identity.
            self.ledger.stage(id, node, Sha256::digest(bytes).into())?;
            Pending::save(&self.ledger.directory, serial, &encrypted)?;
        }
        Ok(())
    }

    pub(super) fn load(
        &self,
        serial: Uuid,
        expected: [u8; 32],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        if !self.ledger.has_recovery(serial)? {
            return Err(Error::ExportUnavailable);
        }
        let dir = Pending::open(&self.ledger.directory)?.ok_or(Error::InvalidRecovery)?;
        let file = dir.file(serial)?.ok_or(Error::InvalidRecovery)?;
        #[cfg(any(target_os = "linux", test))]
        {
            let storage = self.systemd.ok_or(Error::NeedsSystemd)?;
            let bytes = storage.decrypt_bytes(&format!("{serial}.cred"), file)?;
            if bytes.len() > aster_mesh::MAX_UNPROTECTED_PROVISIONING_BYTES
                || Sha256::digest(&*bytes)[..] != expected
            {
                return Err(Error::InvalidRecovery);
            }
            Ok(bytes)
        }
        #[cfg(not(any(target_os = "linux", test)))]
        {
            let _ = (file, expected);
            Err(Error::NeedsSystemd)
        }
    }
}
