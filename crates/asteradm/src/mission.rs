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
        } => storage.init(paths, &mission_name, authority, json),
        MissionCommand::Issue {
            storage,
            mission_name,
            root_secret,
            node,
            grants,
            control_authority,
            out,
        } => {
            #[cfg(not(any(target_os = "linux", test)))]
            let _ = mission_name;
            let path = match (storage, root_secret) {
                (_, Some(path)) => path,
                #[cfg(any(target_os = "linux", test))]
                (Storage::Systemd, None) => {
                    paths.mission_directory(&mission_name)?.join(systemd::NAME)
                }
                (Storage::None, None) => return Err("--storage none requires --root-secret".into()),
            };
            let out = issue_output_path(&node, out);
            let serial = issue::issue(storage, &path, &grants, control_authority, &out)?;
            let display = out.to_string_lossy();
            if json {
                Ok(format!(
                    "{}\n",
                    serde_json::json!({"node": node, "serial": serial, "out": display})
                ))
            } else {
                Ok(format!(
                    "Issued bundle for {node} at {display} (serial {serial})\n"
                ))
            }
        }
    }
}

fn issue_output_path(node: &str, out: Option<PathBuf>) -> PathBuf {
    out.unwrap_or_else(|| PathBuf::from(format!("./{node}.bundle")))
}

impl Storage {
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
                    return Err(
                        "--storage none writes raw bytes and cannot use --json or --authority"
                            .into(),
                    );
                }
                let mut stdout = std::io::stdout().lock();
                stdout.write_all(&*seed)?;
                stdout.flush()?;
                Ok(String::new())
            }
            #[cfg(any(target_os = "linux", test))]
            Self::Systemd => {
                let path = match authority {
                    Some(path) => std::path::absolute(path)?,
                    None => paths.mission_directory(mission_name)?,
                };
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
                file.read_exact(&mut *seed)?;
                if file.read(&mut [0])? != 0 {
                    return Err("mission root secret must be exactly 32 bytes".into());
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
