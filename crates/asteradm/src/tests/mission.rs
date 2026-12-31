use clap::Parser;

use super::*;
use crate::cli::{Cli, Command};

#[test]
fn issue_requires_an_explicit_export_path() {
    let args = [
        "asteradm",
        "mission",
        "issue",
        "sample",
        "--storage",
        "systemd",
        "--node",
        "node",
        "--grant",
        "relay:team:1",
    ];
    assert!(Cli::try_parse_from(args).is_err());
    let Command::Mission {
        command: MissionCommand::Issue { out, .. },
    } = Cli::parse_from(args.into_iter().chain(["--out", "../custom name.bundle"])).command
    else {
        panic!()
    };
    assert_eq!(out, Path::new("../custom name.bundle"));
}

fn mock_systemd(listener: std::os::unix::net::UnixListener, name: &str) {
    use std::io::{BufRead, BufReader};

    use serde_json::json;
    use varlink::{Reply, Request};

    let mut saved = None;
    for method in ["Encrypt", "Decrypt"] {
        let mut stream = BufReader::new(listener.accept().unwrap().0);
        let mut frame = Vec::new();
        stream.read_until(0, &mut frame).unwrap();
        assert_eq!(frame.pop(), Some(0));
        let request: Request<'_> = serde_json::from_slice(&frame).unwrap();
        assert_eq!(request.method, format!("io.systemd.Credentials.{method}"));
        let params = request.parameters.unwrap();
        assert_eq!(params["scope"], "user");
        assert_eq!(params["name"], name);
        let reply = if method == "Encrypt" {
            saved = Some(params["data"].clone());
            json!({"blob": "YmxvYg=="})
        } else {
            assert_eq!(params["blob"], "YmxvYg==");
            json!({"data": saved.take().unwrap()})
        };
        serde_json::to_writer(stream.get_mut(), &Reply::parameters(Some(reply))).unwrap();
        stream.get_mut().write_all(&[0]).unwrap();
    }
}

#[test]
fn systemd_round_trip_requests_user_scope() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("socket");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || mock_systemd(listener, systemd::NAME));
    let storage = systemd::SystemdStorage {
        socket: socket.to_str().unwrap(),
    };
    storage.save(dir.path(), &[7; 32]).unwrap();
    let mut seed = [0; 32];
    let file = File::open(dir.path().join(systemd::NAME)).unwrap();
    storage.decrypt(file, &mut seed).unwrap();
    server.join().unwrap();
    assert_eq!(seed, [7; 32]);
}

#[test]
fn restart_after_staging_restores_original_recipient() -> Result<(), Error> {
    use aster_mesh::{ProvisioningAccess, ReferenceProvisioner, Scope};
    use recovery::Recovery;
    use store::{Ledger, Status};

    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("socket");
    let listener = std::os::unix::net::UnixListener::bind(&socket)?;
    let backend = systemd::SystemdStorage {
        socket: socket.to_str().unwrap(),
    };
    let new = || ReferenceProvisioner::from_seed([3; 32]);
    let mut p = new()?;
    let authority = dir.path().join("authority");
    let output = dir.path().canonicalize()?.join("bundle");
    let ledger = Ledger::open(&authority, &p, true)?;
    let grants = ["relay:team:1".into()];
    let (id, serial) =
        ledger.reserve("a", &issue::parse_grants(&grants)?, false, &output, false)?;
    ledger.begin_generation(id)?;
    let access = ProvisioningAccess::relay(Scope::new("team").unwrap(), vec![1])?;
    let (node, bundle) = p.issue_with_serial(serial, &[access], false)?;
    let bytes = Zeroizing::new(bundle.to_bytes()?);
    let server = std::thread::spawn(move || mock_systemd(listener, &format!("{serial}.cred")));
    Recovery {
        ledger: &ledger,
        systemd: Some(&backend),
    }
    .stage(id, serial, node, &bytes)?;
    drop(ledger);
    drop(p);

    let ledger = Ledger::open(&authority, &new()?, false)?;
    assert!(matches!(ledger.status(id)?, Status::Staging { .. }));
    let resumed = Recovery {
        ledger: &ledger,
        systemd: Some(&backend),
    };
    assert_eq!(
        issue::issue(&mut new()?, resumed, "a", &grants, false, false, &output)?,
        (serial, issue::Outcome::Recovered)
    );
    server.join().unwrap();
    assert!(std::fs::read(&output)? == *bytes);
    let mut restored = new()?;
    ledger.restore(&mut restored)?;
    assert_eq!(
        restored.rekey_registry_entries().collect::<Vec<_>>(),
        [(serial, node)]
    );
    assert!(matches!(ledger.status(id)?, Status::Exported { .. }));
    assert_eq!(ledger.cleanup()?, (1, 0));
    assert_eq!(ledger.cleanup()?, (0, 0));
    assert!(output.exists());
    Ok(())
}

#[test]
fn cleanup_removes_only_registered_copies_and_rejects_links() -> Result<(), Error> {
    use recovery::Pending;
    use store::Ledger;
    let dir = tempfile::tempdir()?;
    let authority = dir.path().join("authority");
    let provisioner = aster_mesh::ReferenceProvisioner::from_seed([2; 32])?;
    let ledger = Ledger::open(&authority, &provisioner, true)?;
    let grants = issue::parse_grants(&["relay:team:1".into()])?;
    let stage = |label: &str| -> Result<_, Error> {
        let (id, serial) = ledger.reserve(label, &grants, false, &dir.path().join(label), false)?;
        ledger.begin_generation(id)?;
        ledger.stage(id, [1; 32], [2; 32])?;
        Pending::save(&ledger.directory, serial, "fixture")?;
        Ok(serial)
    };
    let first = stage("a")?;
    let pending = authority.join("pending");
    assert!(matches!(
        Pending::check_export_directory(&ledger.directory, &File::open(&pending)?),
        Err(Error::ReservedDirectory)
    ));
    let path = pending.join(format!("{first}.cred"));
    let unrelated = pending.join("keep.cred");
    std::fs::rename(&path, &unrelated)?;
    std::os::unix::fs::symlink(&unrelated, &path)?;
    assert!(ledger.cleanup().is_err());
    std::fs::remove_file(&path)?;
    Pending::save(&ledger.directory, first, "fixture")?;
    let second = stage("b")?;
    ledger.abandon("b", second)?;
    assert_eq!(ledger.cleanup()?, (2, 1));
    assert!(!path.exists());
    assert!(!ledger.has_recovery(first)?);
    assert!(unrelated.exists());
    assert_eq!(ledger.cleanup()?, (0, 0));
    Ok(())
}
