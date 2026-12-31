use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use rustix::fs::{Mode, OFlags, open};
use zeroize::Zeroizing;

use crate::{
    Error,
    cli::{MissionCommand, Storage},
};

mod issue;
mod store;
#[cfg(any(target_os = "linux", test))]
mod systemd;

pub(crate) fn run(
    command: MissionCommand,
    json: bool,
    paths: aster_mesh::paths::Paths,
) -> Result<String, Error> {
    match command {
        MissionCommand::Init {
            storage,
            authority,
            mission_name,
            init_ledger,
            root_secret,
        } => {
            if !init_ledger {
                return storage.init(paths, &mission_name, authority, json);
            }
            let directory = authority_directory(paths, &mission_name, authority)?;
            let path = storage.secret_path(root_secret, &directory)?;
            let provisioner =
                aster_mesh::ReferenceProvisioner::from_seed(*storage.decrypt(&path)?)?;
            store::Ledger::open(&directory, &provisioner, true)?;
            let ledger = directory.join(store::NAME);
            if json {
                Ok(format!(
                    "{}\n",
                    serde_json::json!({"ledger": ledger.to_string_lossy()})
                ))
            } else {
                Ok(format!(
                    "Created empty authority ledger at {}\n",
                    ledger.display()
                ))
            }
        }
        MissionCommand::Issue {
            storage,
            mission_name,
            root_secret,
            authority,
            node,
            grants,
            control_authority,
            replace_identity,
            out,
        } => {
            let directory = authority_directory(paths, &mission_name, authority)?;
            let path = storage.secret_path(root_secret, &directory)?;
            let mut provisioner =
                aster_mesh::ReferenceProvisioner::from_seed(*storage.decrypt(&path)?)?;
            let ledger = store::Ledger::open(&directory, &provisioner, false)?;
            let (serial, verified) = issue::issue(
                &mut provisioner,
                &ledger,
                &node,
                &grants,
                control_authority,
                replace_identity,
                &out,
            )?;
            let serial = serial.to_string();
            let action = if verified { "Verified" } else { "Issued" };
            let display = out.to_string_lossy();
            if json {
                Ok(format!(
                    "{}\n",
                    serde_json::json!({"node": node, "serial": serial, "out": display, "verified_existing": verified})
                ))
            } else {
                Ok(format!(
                    "{action} bundle for {node} at {display} (serial {serial})\n"
                ))
            }
        }
    }
}

fn authority_directory(
    paths: aster_mesh::paths::Paths,
    name: &str,
    authority: Option<PathBuf>,
) -> Result<PathBuf, Error> {
    Ok(match authority {
        Some(path) => std::path::absolute(path)?,
        None => paths.mission_directory(name).map_err(Error::InvalidPath)?,
    })
}

impl Storage {
    fn secret_path(self, path: Option<PathBuf>, directory: &Path) -> Result<PathBuf, Error> {
        #[cfg(not(any(target_os = "linux", test)))]
        let _ = directory;
        match (self, path) {
            (_, Some(path)) => Ok(path),
            #[cfg(any(target_os = "linux", test))]
            (Self::Systemd, None) => Ok(directory.join(systemd::NAME)),
            (Self::None, None) => Err(Error::MissingRootSecret),
        }
    }

    fn init(
        self,
        paths: aster_mesh::paths::Paths,
        mission_name: &str,
        authority: Option<PathBuf>,
        json: bool,
    ) -> Result<String, Error> {
        #[cfg(not(any(target_os = "linux", test)))]
        let _ = (paths, mission_name);
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed)?;
        match self {
            Self::None => {
                if json || authority.is_some() {
                    return Err(Error::IncompatibleRawOutput);
                }
                let mut stdout = std::io::stdout().lock();
                stdout.write_all(&*seed)?;
                stdout.flush()?;
                Ok(String::new())
            }
            #[cfg(any(target_os = "linux", test))]
            Self::Systemd => {
                let path = authority_directory(paths, mission_name, authority)?;
                systemd::SYSTEMD.save(&path, &seed)?;
                let display = path.to_string_lossy();
                if json {
                    Ok(format!("{}\n", serde_json::json!({"authority": display})))
                } else {
                    Ok(format!("Created mission authority at {display}\n"))
                }
            }
        }
    }

    fn decrypt(self, path: &Path) -> Result<Zeroizing<[u8; 32]>, Error> {
        let mut file = File::from(open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let mut seed = Zeroizing::new([0u8; 32]);
        match self {
            Self::None => {
                if let Err(e) = file.read_exact(&mut *seed) {
                    return Err(match e.kind() {
                        std::io::ErrorKind::UnexpectedEof => Error::InvalidSecretLength,
                        _ => e.into(),
                    });
                }
                if file.read(&mut [0])? != 0 {
                    return Err(Error::InvalidSecretLength);
                }
            }
            #[cfg(any(target_os = "linux", test))]
            Self::Systemd => systemd::SYSTEMD.decrypt(file, &mut seed)?,
        }
        Ok(seed)
    }
}

#[cfg(test)]
#[path = "tests/mission.rs"]
mod tests;
