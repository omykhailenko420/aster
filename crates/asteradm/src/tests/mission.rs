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
