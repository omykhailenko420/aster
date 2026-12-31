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
mod recovery;
mod store;
#[cfg(any(target_os = "linux", test))]
mod systemd;

pub(crate) fn run(
    command: MissionCommand,
    json: bool,
    paths: aster_mesh::paths::Paths,
) -> Result<String, Error> {
    let admin = |args: crate::cli::AuthorityArgs| {
        let directory = authority_directory(paths, &args.mission_name, args.authority)?;
        store::Ledger::administrative(&directory)
    };
    match command {
        MissionCommand::Status { mission, node } => admin(mission)?.describe(&node, json),
        MissionCommand::Abandon {
            mission,
            node,
            serial,
        } => {
            admin(mission)?.abandon(&node, serial)?;
            Ok(if json {
                format!(
                    "{}\n",
                    serde_json::json!({"node":node,"serial":serial.to_string(),"status":"abandoned"})
                )
            } else {
                format!("Abandoned issuance {serial} for {node}\n")
            })
        }
        MissionCommand::Cleanup { mission, force } => {
            if !force {
                return Err(Error::ForceRequired);
            }
            let (removed, unfinished) = admin(mission)?.cleanup()?;
            Ok(if json {
                format!(
                    "{}\n",
                    serde_json::json!({"removed":removed,"unconfirmed_exports":unfinished})
                )
            } else {
                format!(
                    "Removed {removed} recovery copies ({unfinished} without a confirmed export)\n"
                )
            })
        }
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
            tracing::info!("authority ledger initialized");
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
            if matches!(storage, Storage::None) {
                eprintln!(
                    "Warning: --storage none creates no recovery copy. Protect the plaintext export and keep your own backup."
                );
            }
            let recovery = recovery::Recovery {
                ledger: &ledger,
                #[cfg(any(target_os = "linux", test))]
                systemd: matches!(storage, Storage::Systemd).then_some(&systemd::SYSTEMD),
            };
            let (serial, outcome) = issue::issue(
                &mut provisioner,
                recovery,
                &node,
                &grants,
                control_authority,
                replace_identity,
                &out,
            )?;
            let serial = serial.to_string();
            let action = match outcome {
                issue::Outcome::Issued => "Issued",
                issue::Outcome::Verified => "Verified",
                issue::Outcome::Recovered => "Recovered",
            };
            let display = out.to_string_lossy();
            if json {
                Ok(format!(
                    "{}\n",
                    serde_json::json!({"node": node, "serial": serial, "out": display, "verified_existing": outcome == issue::Outcome::Verified, "recovered": outcome == issue::Outcome::Recovered})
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
