//! Private framed stdio over the Windows runtime's standard pipes.

#[path = "serve/credential.rs"]
mod credential;

use crate::{connection, platform, profile};
use hypershell_core::control::Controller;
use std::{io, process::ExitCode};

pub fn run(options: &profile::Options, endpoint: Option<&std::path::Path>) -> io::Result<ExitCode> {
    let (compiler, context) = profile::setup(options)?;
    let (runtime, _, probe) = platform::runtime()?;
    let control = Controller::new(runtime, compiler, context).map_err(io::Error::other)?;
    let control = match endpoint {
        Some(path) => credential::configure(control, path.to_owned()),
        None => control,
    };
    let result = connection::serve(
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
        &control,
        connection::hello(&probe),
        endpoint.is_some(),
    );
    control.shutdown().map_err(io::Error::other)?;
    result.map(ExitCode::from)
}
