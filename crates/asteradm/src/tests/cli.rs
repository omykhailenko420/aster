use super::*;

#[test]
fn issue_node_labels_follow_ascii_name_rules() {
    let check = |label: &str, valid: bool| {
        let node = format!("--node={label}");
        let args = [
            "asteradm",
            "mission",
            "issue",
            "--storage",
            "systemd",
            "sample",
            "--grant",
            "relay:team:1",
            "--out",
            "bundle",
            &node,
        ];
        assert_eq!(Cli::try_parse_from(args).is_ok(), valid, "label {label:?}");
    };
    for label in ["a", "Z", "0", "node-1.example", "A..--", &"a".repeat(1024)] {
        check(label, true);
    }
    for label in [
        "",
        ".",
        "..",
        ".node",
        "-node",
        "node_name",
        "node name",
        "node/name",
        "node\\name",
        "nödé",
        "９node",
        "node\n",
        "node:",
    ] {
        check(label, false);
    }
}

#[test]
fn mission_names_are_required_single_components() {
    for name in ["alpha", "mission space", "míssion", "a_b", "a.b"] {
        assert!(
            Cli::try_parse_from(["asteradm", "mission", "init", "--storage", "systemd", name])
                .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "asteradm",
                "mission",
                "issue",
                "--storage",
                "systemd",
                name,
                "--node",
                "n",
                "--grant",
                "relay:team:1",
                "--out",
                "bundle"
            ])
            .is_ok()
        );
    }
    for name in ["", ".", "..", "/alpha", "a/b", "a/", "./a"] {
        assert!(
            Cli::try_parse_from(["asteradm", "mission", "init", "--storage", "systemd", name])
                .is_err()
        );
    }
    assert!(Cli::try_parse_from(["asteradm", "mission", "init", "--storage", "systemd"]).is_err());
    assert!(
        Cli::try_parse_from([
            "asteradm",
            "mission",
            "issue",
            "--storage",
            "systemd",
            "--node",
            "n",
            "--grant",
            "relay:team:1",
            "--out",
            "bundle"
        ])
        .is_err()
    );
}
