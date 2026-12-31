use std::process::ExitCode;

use clap::Parser;

mod cli;
mod error;
mod logging;
mod mission;
mod node;

use error::Error;

fn main() -> ExitCode {
    let cli = cli::Cli::parse();
    let _guard = logging::setup();
    let result = match cli.command {
        cli::Command::Mission { command } => {
            mission::run(command, cli.json, aster_mesh::paths::Paths::new(cli.system))
        }
        cli::Command::Node { command } => {
            node::run(command, cli.json, aster_mesh::paths::Paths::new(cli.system))
        }
    }
    .and_then(|text| {
        use std::io::Write;
        match std::io::stdout().lock().write_all(text.as_bytes()) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
            Err(_) => Err(Error::WriteOutput),
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("asteradm: {error}");
            ExitCode::FAILURE
        }
    }
}
