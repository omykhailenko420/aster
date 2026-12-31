use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    process::Command,
};

use aster_mesh::{ProvisioningBundle, ReferenceEnvelopeSealer, Scope, Topic};
use zeroize::Zeroizing;

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!("asteradm-issue-{:x?}", random));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
    fn init(&self) {
        let result = assert_success(
            Command::new(env!("CARGO_BIN_EXE_asteradm"))
                .args(["mission", "init", "sample", "--storage", "none"])
                .env_remove("HOME")
                .env_remove("XDG_DATA_HOME")
                .output()
                .unwrap(),
        );
        let seed = Zeroizing::new(result.stdout);
        assert_eq!(seed.len(), 32);
        let dir = self.0.join("authority");
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        fs::write(dir.join("seed"), &*seed).unwrap();
        assert_success(
            Command::new(env!("CARGO_BIN_EXE_asteradm"))
                .args([
                    "mission",
                    "init",
                    "sample",
                    "--storage",
                    "none",
                    "--init-ledger",
                    "--authority",
                ])
                .arg(&dir)
                .arg("--root-secret")
                .arg(dir.join("seed"))
                .output()
                .unwrap(),
        );
    }

    fn admin(&self, action: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_asteradm"));
        command
            .args(["mission", action, "sample", "--json", "--authority"])
            .arg(self.0.join("authority"));
        command
    }

    fn issue(&self, node: &str, out: &str) -> Command {
        self.issue_grants(node, out, &["member:team/alpha:1:telemetry,messages"])
    }
    fn issue_grants(&self, node: &str, out: &str, grants: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_asteradm"));
        command
            .args([
                "mission",
                "issue",
                "sample",
                "--storage",
                "none",
                "--root-secret",
            ])
            .arg(self.0.join("authority/seed"))
            .arg("--authority")
            .arg(self.0.join("authority"))
            .args(["--node", node, "--out"])
            .arg(self.0.join(out));
        for grant in grants {
            command.args(["--grant", grant]);
        }
        command
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn private(path: &std::path::Path) {
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn grants_and_control_authority_match_request() {
    let temp = Temp::new();
    temp.init();
    let grants = [
        "member:team/alpha:1,2:telemetry,messages",
        "relay:team/bravo:1",
        "content-only:team/charlie:3:telemetry",
    ];
    assert_success(
        temp.issue_grants("member", "member", &grants)
            .output()
            .unwrap(),
    );
    assert_success(
        temp.issue_grants("admin", "admin", &grants)
            .arg("--control-authority")
            .output()
            .unwrap(),
    );
    let a = Scope::new("team/alpha").unwrap();
    let b = Scope::new("team/bravo").unwrap();
    let c = Scope::new("team/charlie").unwrap();
    let t = Topic::new("telemetry").unwrap();
    for name in ["member", "admin"] {
        let mut service = open(&temp, name);
        assert!(service.can_route_event(&a, 1));
        assert!(service.can_open_event_content(&a, &t, 2));
        assert!(!service.can_open_event_content(&a, &t, 3));
        assert!(service.is_route_only(&b, &t, 1));
        assert!(service.is_content_only(&c, &t, 3));
        assert!(!service.can_route_event(&Scope::new("team/delta").unwrap(), 1));
        assert_eq!(service.seal_revocation([1; 32], 1).is_ok(), name == "admin");
    }
}

#[test]
fn issue_uses_root_secret_file_override() {
    let temp = Temp::new();
    temp.init();
    fs::rename(temp.0.join("authority/seed"), temp.0.join("custom.cred")).unwrap();
    assert_success(
        Command::new(env!("CARGO_BIN_EXE_asteradm"))
            .current_dir(&temp.0)
            .args([
                "mission",
                "issue",
                "sample",
                "--storage",
                "none",
                "--root-secret",
                "custom.cred",
                "--authority",
                "authority",
            ])
            .args([
                "--node",
                "node",
                "--grant",
                "relay:team/alpha:1",
                "--out",
                "bundle",
            ])
            .output()
            .unwrap(),
    );
    assert!(open(&temp, "bundle").can_route_event(&Scope::new("team/alpha").unwrap(), 1));
}

#[test]
fn changed_grants_require_replacement() {
    let temp = Temp::new();
    temp.init();
    assert_success(
        temp.issue_grants("node", "one", &["relay:team/alpha:1"])
            .output()
            .unwrap(),
    );
    let mut next = temp.issue_grants("node", "two", &["relay:team/bravo:2"]);
    assert!(!next.output().unwrap().status.success());
    next.arg("--replace-identity");
    assert_success(next.output().unwrap());
    assert_success(next.output().unwrap());
    assert!(open(&temp, "one").can_route_event(&Scope::new("team/alpha").unwrap(), 1));
    let two = open(&temp, "two");
    assert!(two.can_route_event(&Scope::new("team/bravo").unwrap(), 2));
    assert!(!two.can_route_event(&Scope::new("team/alpha").unwrap(), 1));
}

#[test]
fn concurrent_processes_issue_one_identity_per_label() {
    let temp = Temp::new();
    temp.init();
    let children = ["a", "b"].map(|out| {
        temp.issue("same", out)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap()
    });
    let results = children.map(|mut child| child.wait().unwrap().success());
    assert_ne!(results[0], results[1]);
    assert_ne!(temp.0.join("a").exists(), temp.0.join("b").exists());
}

#[test]
fn retries_verify_the_original_export_or_stop() {
    let temp = Temp::new();
    temp.init();
    let mut issue = temp.issue("node", "out");
    issue.arg("--json");
    let run = |cmd: &mut Command| -> serde_json::Value {
        serde_json::from_slice(&assert_success(cmd.output().unwrap()).stdout).unwrap()
    };
    let first = run(&mut issue);
    let status = run(temp.admin("status").args(["--node", "node"]));
    assert_eq!(status["status"], "exported");
    assert_eq!(status["serial"], first["serial"]);
    assert_eq!(status["recovery_copy_present"], false);
    assert_eq!(
        status["grants"][0],
        "member:team/alpha:1:messages,telemetry"
    );
    assert!(
        !temp
            .admin("abandon")
            .args([
                "--node",
                "node",
                "--serial",
                first["serial"].as_str().unwrap()
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(first["verified_existing"], false);
    let retry = run(&mut issue);
    assert_eq!(retry["serial"], first["serial"]);
    assert_eq!(retry["verified_existing"], true);
    assert!(
        !temp
            .issue("node", "different")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!temp.0.join("different").exists());
    let out = temp.0.join("out");
    fs::write(&out, b"partial").unwrap();
    assert!(!issue.output().unwrap().status.success());
    assert_eq!(fs::read(&out).unwrap(), b"partial");
    fs::remove_file(&out).unwrap();
    assert!(!issue.output().unwrap().status.success());
    assert!(!out.exists());
}

#[test]
fn missing_ledger_and_wrong_authority_block_issuance() {
    let temp = Temp::new();
    temp.init();
    let authority = temp.0.join("authority");
    fs::write(authority.join("seed"), [2; 32]).unwrap();
    assert!(!temp.issue("node", "out").output().unwrap().status.success());
    fs::rename(authority.join("authority.redb"), authority.join("saved")).unwrap();
    assert!(!temp.issue("node", "out").output().unwrap().status.success());
    assert!(!authority.join("authority.redb").exists());
    assert!(!temp.0.join("out").exists());
}

#[test]
fn creates_private_output() {
    let temp = Temp::new();
    temp.init();
    let command = temp.issue("node", "bundle");
    assert_success(
        Command::new("sh")
            .args(["-c", "umask 000; exec \"$@\"", "sh"])
            .arg(command.get_program())
            .args(command.get_args())
            .output()
            .unwrap(),
    );
    private(&temp.0.join("bundle"));
    open(&temp, "bundle");
}

#[cfg(target_os = "linux")]
#[test]
fn systemd_round_trip_uses_the_default_mission_directory() {
    if !std::path::Path::new("/run/systemd/io.systemd.Credentials").exists() {
        return;
    }
    for data_home in [None, Some(""), Some("data")] {
        let temp = Temp::new();
        let data = match data_home {
            Some("data") => temp.0.join("data"),
            _ => temp.0.join(".local/share"),
        };
        let command = |action: &str| {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_asteradm"));
            cmd.args(["mission", action, "sample", "--storage", "systemd"])
                .env("PATH", "")
                .env_remove("XDG_DATA_HOME")
                .env("HOME", &temp.0);
            if let Some(value) = data_home {
                cmd.env(
                    "XDG_DATA_HOME",
                    if value.is_empty() {
                        std::path::Path::new("")
                    } else {
                        &data
                    },
                );
            }
            cmd
        };
        assert_success(command("init").output().unwrap());
        let directory = data.join("aster/missions/sample");
        private(&directory.join("root-secret.cred"));
        assert_success(command("init").arg("--init-ledger").output().unwrap());
        private(&directory.join("authority.redb"));
        assert_eq!(
            fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let mut command = command("issue");
        command
            .args([
                "--node",
                "default",
                "--grant",
                "relay:team/alpha:1",
                "--out",
            ])
            .arg(temp.0.join("bundle"));
        assert_success(command.output().unwrap());
        let path = temp.0.join("bundle");
        let original = Zeroizing::new(fs::read(&path).unwrap());
        let serial = ProvisioningBundle::from_bytes(&original).unwrap().serial();
        let copy = directory.join("pending").join(format!("{serial}.cred"));
        private(&copy);
        let encrypted = fs::read(&copy).unwrap();
        assert!(encrypted != *original);
        fs::remove_file(&path).unwrap();
        fs::write(&copy, b"damaged").unwrap();
        assert!(!command.output().unwrap().status.success());
        assert!(!path.exists());
        fs::write(&copy, encrypted).unwrap();
        let result = assert_success(command.arg("--json").output().unwrap());
        let receipt: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(receipt["recovered"], true);
        assert_eq!(receipt["serial"], serial.to_string());
        assert!(fs::read(&path).unwrap() == *original);
        assert!(open(&temp, "bundle").can_route_event(&Scope::new("team/alpha").unwrap(), 1));
    }
}

fn open(temp: &Temp, name: &str) -> ReferenceEnvelopeSealer {
    let bytes = Zeroizing::new(fs::read(temp.0.join(name)).unwrap());
    ReferenceEnvelopeSealer::open(ProvisioningBundle::from_bytes(&bytes).unwrap()).unwrap()
}

#[test]
fn explicit_replacements_keep_prior_exports_and_use_fresh_serials() {
    let temp = Temp::new();
    temp.init();
    let seed = fs::read(temp.0.join("authority/seed")).unwrap();
    let mut serials = std::collections::BTreeSet::new();
    let mut identities = std::collections::BTreeSet::new();
    for out in ["one.bundle", "two.bundle", "three.bundle"] {
        let mut issue = temp.issue("same-node", out);
        if !serials.is_empty() {
            issue.arg("--replace-identity");
        }
        assert_success(issue.output().unwrap());
        let bytes = Zeroizing::new(fs::read(temp.0.join(out)).unwrap());
        let bundle = ProvisioningBundle::from_bytes(&bytes).unwrap();
        let serial = bundle.serial();
        assert_eq!(serial.get_version_num(), 4);
        assert!(serials.insert(serial));
        assert!(identities.insert(ReferenceEnvelopeSealer::open(bundle).unwrap().identity()));
    }
    assert!(seed == fs::read(temp.0.join("authority/seed")).unwrap());
    assert_eq!(fs::read_dir(temp.0.join("authority")).unwrap().count(), 2);
}

fn assert_success(output: std::process::Output) -> std::process::Output {
    assert!(
        output.status.success(),
        "command failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn invalid_seed_length_leaves_no_output() {
    let temp = Temp::new();
    fs::create_dir(temp.0.join("authority")).unwrap();
    for len in [31, 33] {
        fs::write(temp.0.join("authority/seed"), vec![0; len]).unwrap();
        let result = temp.issue("node", "rejected").output().unwrap();
        assert!(!result.status.success());
        assert!(!temp.0.join("rejected").exists());
    }
}

#[test]
fn abandonment_retires_only_the_selected_unfinished_serial() {
    let temp = Temp::new();
    temp.init();
    let items = (1..=17)
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let grant = format!("member:team:{items}:{items}");
    let mut failed = temp.issue_grants("unit", "first", &[&grant]);
    let result = failed.output().unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("too many content grants"));
    let status = || -> serde_json::Value {
        serde_json::from_slice(
            &assert_success(
                temp.admin("status")
                    .args(["--node", "unit"])
                    .output()
                    .unwrap(),
            )
            .stdout,
        )
        .unwrap()
    };
    let operation = status();
    assert_eq!(operation["status"], "generating");
    let serial = operation["serial"].as_str().unwrap();
    let abandon = |id: &str| {
        temp.admin("abandon")
            .args(["--node", "unit", "--serial", id])
            .output()
            .unwrap()
    };
    assert!(!abandon(&uuid::Uuid::new_v4().to_string()).status.success());
    assert_success(abandon(serial));
    assert_eq!(status()["status"], "abandoned");
    assert!(!failed.output().unwrap().status.success());
    assert_success(temp.issue("unit", "second").output().unwrap());
    assert_ne!(status()["serial"], serial);
    assert!(!abandon(serial).status.success());
}

#[test]
fn manual_issuance_warns_and_keeps_tracing_off_stdout() {
    let temp = Temp::new();
    temp.init();
    let result = assert_success(
        temp.issue("private-label", "private-path")
            .arg("--json")
            .env("RUST_LOG", "trace")
            .output()
            .unwrap(),
    );
    let _: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let log = String::from_utf8(result.stderr).unwrap();
    assert!(log.contains("no recovery copy"));
    assert!(log.contains("bundle exported"));
    if !cfg!(debug_assertions) {
        let event = log
            .lines()
            .find(|line| line.contains("bundle exported"))
            .unwrap();
        let event: serde_json::Value = serde_json::from_str(event).unwrap();
        assert_eq!(event["level"], "INFO");
    }
    for private in ["private-label", "private-path", "team/alpha", "messages"] {
        assert!(!log.contains(private));
    }
    assert!(!temp.admin("cleanup").output().unwrap().status.success());
    assert_success(temp.admin("cleanup").arg("--force").output().unwrap());
    assert!(temp.0.join("private-path").exists());
}
