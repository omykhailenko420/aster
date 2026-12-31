use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::Error;

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Storage {
    /// Manage the raw 32-byte root secret yourself.
    None,
    /// Use host credentials as root on systemd 252–255, or user credentials on 256+.
    #[cfg(any(target_os = "linux", test))]
    Systemd,
}

#[derive(Parser)]
#[command(about = "Aster administration utility", disable_help_subcommand = true)]
pub(crate) struct Cli {
    /// Show the result as JSON.
    #[arg(long, global = true)]
    pub json: bool,
    /// Use /var/lib/aster for default data paths.
    #[arg(long, global = true)]
    pub system: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Manage the local mission authority.
    #[command(disable_help_subcommand = true)]
    Mission {
        #[command(subcommand)]
        command: MissionCommand,
    },
    /// Manage local node state.
    #[command(disable_help_subcommand = true)]
    Node {
        #[command(subcommand)]
        command: NodeCommand,
    },
}

#[derive(Subcommand)]
pub(crate) enum MissionCommand {
    /// Show the latest issuance for a device without reading the mission secret.
    Status {
        #[command(flatten)]
        mission: AuthorityArgs,
        #[arg(long, value_name = "LABEL", value_parser = parse_node_label)]
        node: String,
    },
    /// Retire an unfinished operation. This cannot revoke an issued credential.
    Abandon {
        #[command(flatten)]
        mission: AuthorityArgs,
        #[arg(long, value_name = "LABEL", value_parser = parse_node_label)]
        node: String,
        #[arg(long, value_name = "UUID")]
        serial: uuid::Uuid,
    },
    /// Permanently remove all encrypted recovery copies for the mission.
    Cleanup {
        #[command(flatten)]
        mission: AuthorityArgs,
        /// Confirm removal, including copies awaiting export.
        #[arg(long, required = true)]
        force: bool,
    },
    /// Issue a node bundle or verify a previous export using the authority ledger.
    Issue {
        /// Mission name (one path component).
        #[arg(value_name = "MISSION_NAME", value_parser = parse_mission_name)]
        mission_name: String,
        #[arg(long, value_enum)]
        storage: Storage,
        /// Path to the root secret. Required for --storage none.
        #[arg(long, value_name = "PATH", required_if_eq("storage", "none"))]
        root_secret: Option<PathBuf>,
        /// Directory holding authority.redb and the default systemd credential.
        #[arg(long, value_name = "PATH")]
        authority: Option<PathBuf>,
        /// Stable device label. Reuse it to verify an existing export.
        #[arg(long, value_name = "LABEL", value_parser = parse_node_label)]
        node: String,
        /// Access grant: type:scope:epochs[:topics]. Repeat for each grant.
        ///
        /// Types: member, relay, content-only. Epochs and topics use comma-separated lists.
        #[arg(long = "grant", required = true, value_name = "GRANT")]
        grants: Vec<String>,
        /// Create an admin bundle with permission to manage the mission.
        #[arg(long)]
        control_authority: bool,
        /// Issue a fresh identity for a known label. Use a new path. Prior credentials remain valid.
        #[arg(long)]
        replace_identity: bool,
        /// Plaintext bundle export (0600). Repeat the same path to verify a previous export.
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
    },
    /// Create a mission root secret or initialize its ledger.
    Init {
        /// Mission name (one path component).
        #[arg(value_name = "MISSION_NAME", value_parser = parse_mission_name)]
        mission_name: String,
        #[arg(long, value_enum)]
        storage: Storage,
        /// Create an empty ledger for an existing authority. Leave the root secret unchanged.
        #[arg(long)]
        init_ledger: bool,
        /// Existing root secret for --init-ledger. Required with --storage none.
        #[arg(long, value_name = "PATH", requires = "init_ledger")]
        root_secret: Option<PathBuf>,
        /// Authority directory. Defaults to $XDG_DATA_HOME/aster/missions/MISSION_NAME.
        #[arg(long, value_name = "PATH")]
        authority: Option<PathBuf>,
    },
}

#[derive(Args)]
pub(crate) struct AuthorityArgs {
    #[arg(value_name = "MISSION_NAME", value_parser = parse_mission_name)]
    pub mission_name: String,
    /// Directory containing authority.redb.
    #[arg(long, value_name = "PATH")]
    pub authority: Option<PathBuf>,
}

#[derive(Subcommand)]
pub(crate) enum NodeCommand {
    /// Show the local store summary. Stop the node before inspection.
    Inspect {
        /// Node directory containing mesh.redb.
        #[arg(long, value_name = "PATH")]
        state: PathBuf,
    },
    /// Create the node keys and API token.
    #[command(after_help = INIT_HELP)]
    Init(InitArgs),
}

#[derive(Args)]
pub(crate) struct InitArgs {
    /// Directory for keys and the API token. Defaults to $XDG_DATA_HOME/aster/keys.
    #[arg(long, value_name = "PATH")]
    pub state: Option<PathBuf>,
    /// Replace existing node files. This changes the node key and API token.
    #[arg(long)]
    pub force: bool,
}

fn parse_mission_name(value: &str) -> Result<String, Error> {
    aster_mesh::paths::validate_mission_name(value).map_err(Error::InvalidPath)?;
    Ok(value.to_owned())
}

fn parse_node_label(value: &str) -> Result<String, Error> {
    if !value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        return Err(Error::InvalidNodeLabel);
    }
    Ok(value.to_owned())
}

const INIT_HELP: &str = "Example:
  asteradm node init

Files:
  identity.key      Private node key
  identity.key.pub  Public node key
  api-token         API access token

--state DIR overrides only the directory for these three files.
Set state.identity_key_file and credentials.client_token_file in agent.json
to use overridden paths. Node data uses state.directory.
Use --force to replace existing key and token files.";

#[cfg(test)]
#[path = "tests/cli.rs"]
mod tests;
