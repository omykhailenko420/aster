mod admin;
mod request;
mod status;

use std::{
    collections::BTreeMap,
    fs::{DirBuilder, File},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
};

use aster_mesh::ReferenceProvisioner;
use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
    WriteTransaction, backends::FileBackend,
};
pub(super) use request::GrantKind;
use rustix::fs::{Mode, OFlags, open, openat};
use sha2::{Digest, Sha256};
pub(super) use status::IssuanceOperationStatus as Status;
use status::{Event, StoredStatus};
use uuid::Uuid;

use super::{issue::Grant, recovery::Pending};
use crate::Error;

pub(super) const NAME: &str = "authority.redb";
const VERSION: u32 = 1;
type Id = [u8; 32];
type Serial = [u8; 16];
const METADATA: TableDefinition<(), (u32, Id, Id)> = TableDefinition::new("metadata");
const OPERATIONS: TableDefinition<Id, (Serial, Id, &[u8], StoredStatus)> =
    TableDefinition::new("operations");
const SERIALS: TableDefinition<Serial, Id> = TableDefinition::new("serials");

const LABELS: TableDefinition<&str, (Id, bool)> = TableDefinition::new("labels");
// Created on first use so earlier v1 ledgers can still open.
const RECOVERY: TableDefinition<Serial, Id> = TableDefinition::new("recovery");
const REGISTRY: TableDefinition<(), &[u8]> = TableDefinition::new("registry");

pub(super) struct Ledger {
    db: Database,
    pub(super) directory: File,
    mission: Id,
    authority: Id,
}

impl Ledger {
    pub(super) fn open(
        path: &Path,
        provisioner: &ReferenceProvisioner,
        create: bool,
    ) -> Result<Self, Error> {
        if !create {
            let ledger = Self::administrative(path)?;
            if ledger.mission != provisioner.mission_id()
                || ledger.authority != provisioner.authority_id()
            {
                return Err(Error::WrongAuthority);
            }
            return Ok(ledger);
        }
        let (directory, file) = ledger_file(path, true)?;
        let db = Database::builder().create_with_backend(FileBackend::new(file))?;
        let mission = provisioner.mission_id();
        let authority = provisioner.authority_id();
        let ledger = Self {
            db,
            directory,
            mission,
            authority,
        };
        let write = ledger.write()?;
        write
            .open_table(METADATA)?
            .insert((), (VERSION, mission, authority))?;
        write.open_table(OPERATIONS)?;
        write.open_table(SERIALS)?;
        write.open_table(LABELS)?;
        write.open_table(REGISTRY)?;
        write.commit()?;
        ledger.directory.sync_all()?;
        Ok(ledger)
    }

    pub(super) fn administrative(path: &Path) -> Result<Self, Error> {
        let (directory, file) = ledger_file(path, false)?;
        let db = Database::builder().create_with_backend(FileBackend::new(file))?;

        let read = db.begin_read()?;
        let (version, stored_mission, stored_authority) = read
            .open_table(METADATA)?
            .get(())?
            .ok_or(Error::InvalidLedger("missing metadata"))?
            .value();

        match version {
            VERSION => (),
            // 1 => ledger.migrate_v1_to_v2()?,
            other => return Err(Error::UnsupportedVersion(other)),
        }
        if read.open_table(OPERATIONS)?.len()? != read.open_table(SERIALS)?.len()? {
            return Err(Error::InvalidLedger("inconsistent serial index"));
        }
        read.open_table(LABELS)?;
        read.open_table(REGISTRY)?;
        Ok(Self {
            db,
            directory,
            mission: stored_mission,
            authority: stored_authority,
        })
    }

    // fn migrate_v1_to_v2(&self) -> Result<(), Error> {
    //     // Update records and the metadata version in one write transaction.
    // }

    fn write(&self) -> Result<WriteTransaction, Error> {
        let mut write = self.db.begin_write()?;
        write
            .set_durability(Durability::Immediate)
            .map_err(Error::internal)?;
        Ok(write)
    }

    pub(super) fn restore(&self, provisioner: &mut ReferenceProvisioner) -> Result<(), Error> {
        let read = self.db.begin_read()?;
        let serials = read.open_table(SERIALS)?;
        let labels = read.open_table(LABELS)?;
        let mut issued = BTreeMap::new();
        for row in read.open_table(OPERATIONS)?.iter()? {
            let (id, operation) = row?;
            let (serial, hash, bytes, status) = operation.value();
            if self.digest(bytes) != hash
                || serials.get(serial)?.map(|v| v.value()) != Some(id.value())
            {
                return Err(Error::InvalidLedger("request or serial mismatch"));
            }
            let label = request::decode(bytes)?.node();
            let current = labels
                .get(label)?
                .ok_or(Error::InvalidLedger("missing label"))?
                .value()
                .0;
            match Status::decode(status)? {
                Status::Issued { node, .. } | Status::Exported { node, .. } => {
                    issued.insert(Uuid::from_bytes(serial), node);
                }
                Status::Abandoned(_) => (),
                _ if current != id.value() => {
                    return Err(Error::InvalidLedger("orphaned reservation"));
                }
                _ => (),
            }
        }
        let registry = read.open_table(REGISTRY)?;
        let Some(bytes) = registry.get(())? else {
            return if issued.is_empty() {
                Ok(())
            } else {
                Err(Error::InvalidRegistry)
            };
        };
        let count = issued.len() as u64;
        if provisioner.import_rekey_registry(bytes.value(), count)? != count
            || provisioner
                .rekey_registry_entries()
                .any(|(serial, node)| issued.get(&serial) != Some(&node))
        {
            return Err(Error::InvalidRegistry);
        }
        Ok(())
    }

    fn digest(&self, request: &[u8]) -> Id {
        Sha256::new()
            .chain_update(b"aster/issue/v1")
            .chain_update(self.mission)
            .chain_update(self.authority)
            .chain_update(request)
            .finalize()
            .into()
    }

    pub(super) fn reserve(
        &self,
        node: &str,
        grants: &[Grant],
        control_authority: bool,
        out: &Path,
        replace: bool,
    ) -> Result<(Id, Uuid), Error> {
        if grants.is_empty() {
            return Err(Error::MissingGrant);
        }
        let buffer = request::encode(node, grants, control_authority);
        let request = buffer.finished_data();
        let digest = self.digest(request);
        let candidate: Id = Sha256::new()
            .chain_update(b"aster/operation/v1")
            .chain_update(self.authority)
            .chain_update(node)
            .chain_update([0])
            .chain_update(out.as_os_str().as_encoded_bytes())
            .finalize()
            .into();
        let write = self.write()?;
        let serial = {
            let mut operations = write.open_table(OPERATIONS)?;
            let mut serials = write.open_table(SERIALS)?;
            let mut labels = write.open_table(LABELS)?;
            let status = if let Some(current) = labels.get(node)? {
                let (id, replacement) = current.value();
                let row = operations
                    .get(id)?
                    .ok_or(Error::InvalidLedger("missing operation"))?;
                let (serial, hash, original, status) = row.value();
                let status = Status::decode(status)?;
                if matches!(status, Status::Abandoned(_)) {
                    if candidate == id || replacement != replace {
                        return Err(Error::Abandoned);
                    }
                    Status::Reserved
                } else if !replace || (replacement && candidate == id) {
                    if hash != digest || original != request {
                        return Err(Error::RequestChanged);
                    }
                    if candidate != id {
                        return Err(Error::WrongExportPath);
                    }
                    return Ok((id, Uuid::from_bytes(serial)));
                } else {
                    status.transition(Event::Replace)?
                }
            } else if replace {
                return Err(Error::NoIdentity);
            } else {
                Status::Reserved
            };
            if operations.get(candidate)?.is_some() {
                return Err(Error::ReusedPath);
            }
            match std::fs::symlink_metadata(out) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
                Ok(_) => return Err(Error::OutputExists),
            }
            labels.insert(node, (candidate, replace))?;
            let serial = Uuid::new_v4();
            if serials.insert(serial.into_bytes(), candidate)?.is_some() {
                return Err(Error::SerialConflict);
            }
            operations.insert(
                candidate,
                (serial.into_bytes(), digest, request, status.encode()),
            )?;
            serial
        };
        write.commit()?;
        Ok((candidate, serial))
    }

    fn transition(write: &WriteTransaction, id: Id, event: Event) -> Result<Status, Error> {
        let mut operations = write.open_table(OPERATIONS)?;
        let row = operations
            .get(id)?
            .ok_or(Error::InvalidLedger("missing reservation"))?;
        let (serial, hash, request, status) = row.value();
        let current = Status::decode(status)?;
        let next = current.transition(event)?;
        if matches!(next, Status::Staging { .. }) {
            write.open_table(RECOVERY)?.insert(serial, id)?;
        }
        if current != next {
            let bytes = request.to_vec();
            drop(row);
            operations.insert(id, (serial, hash, bytes.as_slice(), next.encode()))?;
        }
        Ok(next)
    }

    pub(super) fn has_recovery(&self, serial: Uuid) -> Result<bool, Error> {
        let read = self.db.begin_read()?;
        let table = match read.open_table(RECOVERY) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        Ok(table.get(serial.into_bytes())?.is_some())
    }

    pub(super) fn status(&self, id: Id) -> Result<Status, Error> {
        let read = self.db.begin_read()?;
        let operations = read.open_table(OPERATIONS)?;
        let row = operations
            .get(id)?
            .ok_or(Error::InvalidLedger("missing operation"))?;
        Status::decode(row.value().3)
    }

    fn update(&self, id: Id, event: Event) -> Result<(), Error> {
        let write = self.write()?;
        let next = Self::transition(&write, id, event)?;
        write.commit()?;
        tracing::debug!(status = %next, "issuance state saved");
        Ok(())
    }

    pub(super) fn begin_generation(&self, id: Id) -> Result<(), Error> {
        self.update(id, Event::Begin)
    }

    #[cfg(any(target_os = "linux", test))]
    pub(super) fn stage(&self, id: Id, node: Id, bundle_hash: Id) -> Result<(), Error> {
        self.update(id, Event::Stage { node, bundle_hash })
    }

    pub(super) fn exported(&self, id: Id) -> Result<(), Error> {
        self.update(id, Event::Export)
    }

    pub(super) fn record(
        &self,
        id: Id,
        node: Id,
        bundle_hash: Id,
        registry: &[u8],
    ) -> Result<(), Error> {
        let write = self.write()?;
        Self::transition(&write, id, Event::Record { node, bundle_hash })?;
        write.open_table(REGISTRY)?.insert((), registry)?;
        write.commit()?;
        Ok(())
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
        return Err(Error::InsecureDirectory);
    }
    let mut flags = flags | OFlags::RDWR | OFlags::NONBLOCK;
    if create {
        flags |= OFlags::CREATE | OFlags::EXCL;
    }
    let file = match openat(&directory, NAME, flags, Mode::from_raw_mode(0o600)) {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Err(Error::MissingLedger),
        Err(rustix::io::Errno::EXIST) => return Err(Error::AlreadyExists(NAME)),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != owner
        || meta.mode() & 0o7777 != 0o600
        || (!create && meta.len() == 0)
    {
        return Err(Error::InsecureLedger);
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
        let reserve = |l: &Ledger, grant: &str| {
            let grants = super::super::issue::parse_grants(&[grant.into()])?;
            l.reserve("a", &grants, false, &dir.path().join("out"), false)
        };
        let (id, serial) = reserve(&ledger, "relay:x:2,1")?;
        let interrupted = ledger.db.begin_write()?;
        interrupted
            .open_table(SERIALS)?
            .remove(serial.into_bytes())?;
        drop(interrupted);
        drop(ledger);
        let ledger = open(false)?;
        assert_eq!((id, serial), reserve(&ledger, "relay:x:1,2,2")?);
        assert!(matches!(
            reserve(&ledger, "relay:x:3"),
            Err(Error::RequestChanged)
        ));
        ledger.begin_generation(id)?;
        drop(ledger);
        let ledger = open(false)?;
        assert!(matches!(
            ledger.begin_generation(id),
            Err(Error::InterruptedGeneration)
        ));
        Ok(())
    }

    #[test]
    fn missing_registry_blocks_further_issuance() -> Result<(), Error> {
        let dir = tempfile::tempdir()?;
        let mut p = ReferenceProvisioner::from_seed([1; 32])?;
        let ledger = Ledger::open(&dir.path().join("mission"), &p, true)?;
        super::super::issue::issue(
            &mut p,
            super::super::recovery::Recovery {
                ledger: &ledger,
                systemd: None,
            },
            "one",
            &["relay:x:1".into()],
            false,
            false,
            &dir.path().join("out"),
        )?;
        let write = ledger.write()?;
        write.open_table(REGISTRY)?.remove(())?;
        write.commit()?;
        let mut reopened = ReferenceProvisioner::from_seed([1; 32])?;
        assert!(matches!(
            ledger.restore(&mut reopened),
            Err(Error::InvalidRegistry)
        ));
        Ok(())
    }

    #[test]
    fn rejects_wrong_authority_and_schema() -> Result<(), Error> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("mission");
        let p = ReferenceProvisioner::from_seed([1; 32])?;
        Ledger::open(&path, &p, true)?;
        let other = ReferenceProvisioner::from_seed([2; 32])?;
        assert!(matches!(
            Ledger::open(&path, &other, false),
            Err(Error::WrongAuthority)
        ));
        let ledger = Ledger::open(&path, &p, false)?;
        let write = ledger.db.begin_write()?;
        write
            .open_table(METADATA)?
            .insert((), (VERSION + 1, ledger.mission, ledger.authority))?;
        write.commit()?;
        drop(ledger);
        assert!(matches!(
            Ledger::open(&path, &p, false),
            Err(Error::UnsupportedVersion(2))
        ));
        Ok(())
    }
}
