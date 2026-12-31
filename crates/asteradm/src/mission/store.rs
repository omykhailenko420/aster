use std::{
    fs::{DirBuilder, File},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
};

use aster_mesh::ReferenceProvisioner;
use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
    backends::FileBackend,
};
use rustix::fs::{Mode, OFlags, open, openat};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::issue::{Grant, parse_grants};
use crate::Error;

pub(super) const NAME: &str = "authority.redb";
const VERSION: u32 = 1;
type Id = [u8; 32];
type Serial = [u8; 16];
const METADATA: TableDefinition<(), (u32, Id, Id)> = TableDefinition::new("metadata");
const OPERATIONS: TableDefinition<Id, (Serial, Id, &[u8], &str)> =
    TableDefinition::new("operations");
const SERIALS: TableDefinition<Serial, Id> = TableDefinition::new("serials");

pub(super) struct Ledger {
    db: Database,
    mission: Id,
    authority: Id,
}

impl Ledger {
    pub(super) fn open(
        path: &Path,
        provisioner: &ReferenceProvisioner,
        create: bool,
    ) -> Result<Self, Error> {
        let (directory, file) = ledger_file(path, create)?;
        let db = Database::builder().create_with_backend(FileBackend::new(file))?;
        let mission = provisioner.mission_id();
        let authority = provisioner.authority_id();
        if create {
            let mut write = db.begin_write()?;
            write.set_durability(Durability::Immediate)?;
            write
                .open_table(METADATA)?
                .insert((), (VERSION, mission, authority))?;
            write.open_table(OPERATIONS)?;
            write.open_table(SERIALS)?;
            write.commit()?;
            directory.sync_all()?;
        } else {
            let read = db.begin_read()?;
            let (version, stored_mission, stored_authority) = read
                .open_table(METADATA)?
                .get(())?
                .ok_or("missing authority ledger metadata")?
                .value();
            if version != VERSION {
                return Err(format!("unsupported authority ledger version {version}").into());
            }
            if (stored_mission, stored_authority) != (mission, authority) {
                return Err("ledger belongs to a different authority".into());
            }
            if read.open_table(OPERATIONS)?.len()? != read.open_table(SERIALS)?.len()? {
                return Err("inconsistent authority ledger serial index".into());
            }
        }
        Ok(Self {
            db,
            mission,
            authority,
        })
    }

    #[allow(
        dead_code,
        reason = "awaiting provisioner support for reserved serials"
    )]
    pub(super) fn reserve(
        &self,
        id: Id,
        node: &str,
        grants: &[String],
        control_authority: bool,
    ) -> Result<Uuid, Error> {
        #[derive(serde::Serialize)]
        struct Request<'a> {
            node: &'a str,
            grants: Vec<Grant>,
            control_authority: bool,
        }

        if grants.is_empty() {
            return Err("at least one grant is required".into());
        }
        let request = serde_json::to_vec(&Request {
            node,
            grants: parse_grants(grants)?,
            control_authority,
        })?;
        let digest: Id = Sha256::new()
            .chain_update(b"aster/issue/v1")
            .chain_update(self.mission)
            .chain_update(self.authority)
            .chain_update(&request)
            .finalize()
            .into();
        let mut write = self.db.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        let serial = {
            let mut operations = write.open_table(OPERATIONS)?;
            let mut serials = write.open_table(SERIALS)?;
            if let Some(row) = operations.get(id)? {
                let (serial, hash, original, status) = row.value();
                if hash != digest || original != request {
                    return Err("operation ID already used for another request".into());
                }
                if status != "reserved" || serials.get(serial)?.map(|v| v.value()) != Some(id) {
                    return Err("invalid authority reservation".into());
                }
                return Ok(Uuid::from_bytes(serial));
            }
            let serial = Uuid::new_v4();
            if serials.insert(serial.into_bytes(), id)?.is_some() {
                return Err("serial already reserved".into());
            }
            operations.insert(
                id,
                (serial.into_bytes(), digest, request.as_slice(), "reserved"),
            )?;
            serial
        };
        write.commit()?;
        Ok(serial)
    }
}

fn ledger_file(path: &Path, create: bool) -> Result<(File, File), Error> {
    if create {
        DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    }
    let flags = OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let directory = File::from(open(
        path,
        flags | OFlags::DIRECTORY | OFlags::RDONLY,
        Mode::empty(),
    )?);
    let owner = rustix::process::geteuid().as_raw();
    let meta = directory.metadata()?;
    if meta.uid() != owner || meta.mode() & 0o7777 != 0o700 {
        return Err("use the authority owner's account and a directory with mode 0700".into());
    }
    let mut flags = flags | OFlags::RDWR | OFlags::NONBLOCK;
    if create {
        flags |= OFlags::CREATE | OFlags::EXCL;
    }
    let file = File::from(openat(&directory, NAME, flags, Mode::from_raw_mode(0o600))?);
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != owner
        || meta.mode() & 0o7777 != 0o600
        || (!create && meta.len() == 0)
    {
        return Err("expected a private, owner-only authority.redb file with mode 0600".into());
    }
    Ok((directory, file))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservations_survive_reopen() -> Result<(), Error> {
        let dir = tempfile::tempdir()?;
        let p = ReferenceProvisioner::from_seed([1; 32])?;
        let open = |create| Ledger::open(&dir.path().join("mission"), &p, create);
        assert!(open(false).is_err());
        let ledger = open(true)?;
        assert!(open(false).is_err());
        let reserve =
            |l: &Ledger, id, grant: &str| l.reserve([id; 32], "a", &[grant.into()], false);
        let serial = reserve(&ledger, 1, "relay:x:2,1")?;
        let interrupted = ledger.db.begin_write()?;
        interrupted
            .open_table(SERIALS)?
            .remove(serial.into_bytes())?;
        drop(interrupted);
        drop(ledger);
        let ledger = open(false)?;
        assert_eq!(serial, reserve(&ledger, 1, "relay:x:1,2,2")?);
        assert!(reserve(&ledger, 1, "relay:x:3").is_err());
        assert_ne!(serial, reserve(&ledger, 2, "relay:x:1,2")?);
        Ok(())
    }

    #[test]
    fn rejects_wrong_authority_and_schema() -> Result<(), Error> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("mission");
        let p = ReferenceProvisioner::from_seed([1; 32])?;
        Ledger::open(&path, &p, true)?;
        let other = ReferenceProvisioner::from_seed([2; 32])?;
        assert!(Ledger::open(&path, &other, false).is_err());
        let ledger = Ledger::open(&path, &p, false)?;
        let write = ledger.db.begin_write()?;
        write
            .open_table(METADATA)?
            .insert((), (VERSION + 1, ledger.mission, ledger.authority))?;
        write.commit()?;
        drop(ledger);
        assert!(Ledger::open(&path, &p, false).is_err());
        Ok(())
    }
}
