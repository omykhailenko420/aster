use clap::Parser;

use super::*;
use crate::cli::{Cli, Command};

#[test]
fn issue_output_defaults_to_label_and_preserves_explicit_paths() {
    for output in [
        None,
        Some("../custom name.bundle"),
        Some("/var/tmp/custom.bundle"),
    ] {
        let mut args = vec![
            "asteradm",
            "mission",
            "issue",
            "--storage",
            "systemd",
            "sample",
            "--node",
            "Node-1.example",
            "--grant",
            "relay:team:1",
        ];
        if let Some(path) = output {
            args.extend(["--out", path]);
        }
        let Command::Mission {
            command: MissionCommand::Issue { node, out, .. },
        } = Cli::try_parse_from(args).unwrap().command
        else {
            panic!("expected mission issue")
        };
        let path = issue_output_path(&node, out);
        assert_eq!(
            path.as_os_str(),
            output.unwrap_or("./Node-1.example.bundle")
        );
        if output.is_none() {
            assert_eq!(
                std::path::absolute(path).unwrap(),
                std::env::current_dir()
                    .unwrap()
                    .join("Node-1.example.bundle")
            );
        }
    }
}

fn mock_systemd(listener: std::os::unix::net::UnixListener) {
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
        assert_eq!(params["name"], "root-secret.cred");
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
    let server = std::thread::spawn(move || mock_systemd(listener));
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
