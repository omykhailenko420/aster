#[cfg(target_os = "linux")]
use std::fs;
use std::process::Command;

#[cfg(target_os = "linux")]
#[test]
fn preserves_existing_root_secret() {
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join("root-secret.cred"), b"existing").unwrap();
    fs::write(temp.path().join("unrelated"), b"keep").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .args([
            "mission",
            "init",
            "sample",
            "--storage",
            "systemd",
            "--authority",
        ])
        .arg(temp.path())
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert_eq!(
        fs::read(temp.path().join("root-secret.cred")).unwrap(),
        b"existing"
    );
    assert_eq!(fs::read(temp.path().join("unrelated")).unwrap(), b"keep");
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 2);
}

#[cfg(target_os = "linux")]
#[test]
fn failed_write_removes_partial_outputs() {
    if !std::path::Path::new("/run/systemd/io.systemd.Credentials").exists() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("authority");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("unrelated"), b"keep").unwrap();
    let result = Command::new("sh")
        .args([
            "-c",
            "ulimit -f 0; trap '' XFSZ; exec \"$@\"",
            "sh",
            env!("CARGO_BIN_EXE_asteradm"),
            "mission",
            "init",
            "sample",
            "--storage",
            "systemd",
            "--authority",
        ])
        .arg(&path)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!path.join("root-secret.cred").exists());
    assert!(!path.join("state.json").exists());
    assert_eq!(fs::read(path.join("unrelated")).unwrap(), b"keep");
}

#[cfg(not(target_os = "linux"))]
#[test]
fn systemd_is_excluded_from_non_linux_binaries() {
    let result = Command::new(env!("CARGO_BIN_EXE_asteradm"))
        .args(["mission", "init", "sample", "--storage", "systemd"])
        .env_remove("XDG_DATA_HOME")
        .env_remove("HOME")
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
}

#[test]
fn requires_explicit_storage_and_clean_binary_output() {
    for args in [
        &[][..],
        &["--storage", "none", "--json"],
        &["--storage", "none", "--authority", "dir"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_asteradm"))
            .args(["mission", "init", "sample"])
            .args(args)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
}

#[test]
fn ledger_requires_an_existing_authority_and_never_replaces_it() {
    use std::{fs, os::unix::fs::MetadataExt};
    let temp = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_asteradm"));
    cmd.env("XDG_DATA_HOME", temp.path())
        .current_dir(temp.path())
        .args([
            "mission",
            "init",
            "sample",
            "--storage",
            "none",
            "--init-ledger",
            "--root-secret",
            "seed",
        ]);
    assert!(!cmd.output().unwrap().status.success());
    fs::write(temp.path().join("seed"), [1; 32]).unwrap();
    assert!(cmd.output().unwrap().status.success());
    let dir = temp.path().join("aster/missions/sample");
    assert_eq!(dir.metadata().unwrap().mode() & 0o777, 0o700);
    assert_eq!(
        dir.join("authority.redb").metadata().unwrap().mode() & 0o777,
        0o600
    );
    assert!(!cmd.output().unwrap().status.success());
    assert_eq!(fs::read(temp.path().join("seed")).unwrap(), [1; 32]);
}
