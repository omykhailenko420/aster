use std::{
    ffi::OsStr,
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};

use aster_mesh::{
    MAX_UNPROTECTED_PROVISIONING_BYTES, ProvisioningAccess, ReferenceProvisioner, Scope, Topic,
};
use rustix::fs::{Mode, OFlags, open, openat};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    recovery::Recovery,
    store::{GrantKind, Status},
};
use crate::Error;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Grant {
    pub(super) kind: GrantKind,
    pub(super) scope: String,
    pub(super) epochs: Vec<u64>,
    pub(super) topics: Vec<String>,
}
impl Grant {
    fn parse(value: &str) -> Result<Self, Error> {
        let parts: Vec<_> = value.split(':').collect();
        if !(3..=4).contains(&parts.len()) {
            return Err(Error::InvalidGrant);
        }
        let mut epochs = parts[2]
            .split(',')
            .map(str::parse)
            .collect::<Result<Vec<u64>, _>>()?;
        epochs.sort_unstable();
        epochs.dedup();
        let mut topics = parts
            .get(3)
            .map(|part| part.split(',').map(str::to_owned).collect::<Vec<_>>())
            .unwrap_or_default();
        topics.sort();
        topics.dedup();
        let grant = Self {
            kind: match parts[0] {
                "member" => GrantKind::Member,
                "content-only" => GrantKind::ContentOnly,
                "relay" if topics.is_empty() => GrantKind::Relay,
                _ => return Err(Error::InvalidGrantKind),
            },
            scope: parts[1].into(),
            epochs,
            topics,
        };
        grant.access()?;
        Ok(grant)
    }
    fn access(&self) -> Result<ProvisioningAccess, Error> {
        let scope =
            Scope::new(self.scope.clone()).map_err(|e| Error::InvalidGrantName(e.to_string()))?;
        let topics = self
            .topics
            .iter()
            .map(|topic| {
                Topic::new(topic.clone()).map_err(|e| Error::InvalidGrantName(e.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(match self.kind {
            GrantKind::Member => ProvisioningAccess::member(scope, self.epochs.clone(), topics)?,
            GrantKind::ContentOnly => {
                ProvisioningAccess::content_only(scope, self.epochs.clone(), topics)?
            }
            GrantKind::Relay => ProvisioningAccess::relay(scope, self.epochs.clone())?,
            _ => return Err(Error::InvalidGrantKind),
        })
    }
}

pub(super) fn parse_grants(grants: &[String]) -> Result<Vec<Grant>, Error> {
    let mut grants = grants
        .iter()
        .map(|grant| Grant::parse(grant))
        .collect::<Result<Vec<_>, _>>()?;
    grants.sort();
    grants.dedup();
    Ok(grants)
}

#[derive(Debug, PartialEq)]
pub(super) enum Outcome {
    Issued,
    Verified,
    Recovered,
}

pub(super) fn issue(
    provisioner: &mut ReferenceProvisioner,
    recovery: Recovery<'_>,
    node: &str,
    grants: &[String],
    control_authority: bool,
    replace: bool,
    out: &Path,
) -> Result<(Uuid, Outcome), Error> {
    let grants = parse_grants(grants)?;
    let accesses = grants
        .iter()
        .map(Grant::access)
        .collect::<Result<Vec<_>, _>>()?;
    let name = out.file_name().ok_or(Error::InvalidExportPath)?;
    let path = std::path::absolute(out)?;
    let parent = path
        .parent()
        .ok_or(Error::InvalidExportPath)?
        .canonicalize()?;
    let directory = File::from(open(
        &parent,
        OFlags::DIRECTORY | OFlags::RDONLY | FILE_FLAGS,
        Mode::empty(),
    )?);
    let path = parent.join(name);
    let ledger = recovery.ledger;
    super::recovery::Pending::check_export_directory(&ledger.directory, &directory)?;
    ledger.restore(provisioner)?;
    let (id, serial) = ledger.reserve(node, &grants, control_authority, &path, replace)?;
    let status = ledger.status(id)?;
    tracing::info!(%serial, %status, "issuance opened");
    let exists = match std::fs::symlink_metadata(&path) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };
    let (bytes, outcome) = match status {
        Status::Reserved => {
            if exists {
                return Err(Error::OutputExists);
            }
            ledger.begin_generation(id)?;
            let (identity, bundle) =
                provisioner.issue_with_serial(serial, &accesses, control_authority)?;
            let bytes = Zeroizing::new(bundle.to_bytes()?);
            #[cfg(any(target_os = "linux", test))]
            recovery.stage(id, serial, identity, &bytes)?;
            ledger.record(
                id,
                identity,
                Sha256::digest(&*bytes).into(),
                &provisioner.export_rekey_registry()?,
            )?;
            (bytes, Outcome::Issued)
        }
        Status::Generating => return Err(Error::InterruptedGeneration),
        Status::Abandoned(_) => return Err(Error::Abandoned),
        Status::Staging { node, bundle_hash } => {
            if exists {
                return Err(Error::OutputExists);
            }
            let bytes = recovery.load(serial, bundle_hash)?;
            let bundle = aster_mesh::ProvisioningBundle::from_bytes(&bytes)?;
            provisioner.restore_issued_bundle(bundle, serial, node)?;
            ledger.record(id, node, bundle_hash, &provisioner.export_rekey_registry()?)?;
            tracing::info!(%serial, "resumed staged issuance");
            (bytes, Outcome::Recovered)
        }
        Status::Issued { bundle_hash, .. } | Status::Exported { bundle_hash, .. } => {
            if exists {
                verify_export(&directory, name, bundle_hash)?;
                if matches!(status, Status::Issued { .. }) {
                    ledger.exported(id)?;
                }
                tracing::info!(%serial, "existing export verified");
                return Ok((serial, Outcome::Verified));
            }
            let bytes = recovery.load(serial, bundle_hash)?;
            tracing::info!(%serial, "recovered recorded bundle");
            (bytes, Outcome::Recovered)
        }
    };
    write_export(&directory, name, &bytes)
        .map_err(|source| Error::ExportFailed { serial, source })?;
    ledger.exported(id)?;
    tracing::info!(%serial, "bundle exported");
    Ok((serial, outcome))
}

const FILE_FLAGS: OFlags = OFlags::CLOEXEC.union(OFlags::NOFOLLOW);

fn verify_export(directory: &File, name: &OsStr, expected: [u8; 32]) -> Result<(), Error> {
    let file = openat(
        directory,
        name,
        FILE_FLAGS | OFlags::RDONLY | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| Error::ExportUnavailable)?;
    let file = File::from(file);
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
    {
        return Err(Error::InsecureExport);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    (&file)
        .take(MAX_UNPROTECTED_PROVISIONING_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_UNPROTECTED_PROVISIONING_BYTES || Sha256::digest(&*bytes)[..] != expected {
        return Err(Error::ExportMismatch);
    }
    file.sync_all()?;
    directory.sync_all()?;
    Ok(())
}

fn write_export(directory: &File, name: &OsStr, bytes: &[u8]) -> std::io::Result<()> {
    let mut output = File::from(openat(
        directory,
        name,
        FILE_FLAGS | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        Mode::from_raw_mode(0o600),
    )?);
    output.write_all(bytes)?;
    output.sync_all()?;
    directory.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_grants_using_existing_name_rules() {
        for value in [
            "member:team/alpha:1:telemetry,messages",
            "relay:team/bravo:0,1,2",
            "content-only:team/charlie:1:telemetry",
        ] {
            assert!(Grant::parse(value).unwrap().access().is_ok());
        }
        for value in [
            "member:team/alpha:1",
            "content-only:team/alpha:1",
            "relay:team/bravo:1:telemetry",
            "unknown:team/alpha:1",
            "member:team/alpha:1:*",
            "relay:team/*:1",
            "relay:team/alpha:*",
            "relay:team/alpha:1,",
            "relay:team/alpha:",
            "relay:team//alpha:1",
            "member:team/alpha:1:telemetry:messages",
            "member:team/alpha:1:telemetry,",
            "member:team/alpha:18446744073709551616:telemetry",
        ] {
            assert!(Grant::parse(value).is_err());
        }
    }

    #[test]
    fn grant_lists_have_canonical_order_and_no_duplicates() {
        assert_eq!(
            Grant::parse("member:team/alpha:2,1,1:telemetry,messages,telemetry").unwrap(),
            Grant::parse("member:team/alpha:1,2:messages,telemetry").unwrap()
        );
    }
}
