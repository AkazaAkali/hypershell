//! Shared proto=2 session semantics; platform modules own transport and cleanup.
use hypershell_core::{
    control::Controller,
    protocol::{read_frame, write_frame, Message, Request, Response, PROTOCOL_VERSION},
};
use serde_json::Value;
use std::io::{self, Read, Write};

pub fn hello(report: &hypershell_core::capabilities::ProbeReport) -> Value {
    serde_json::json!({
        "proto": PROTOCOL_VERSION, "version": env!("CARGO_PKG_VERSION"), "probe": report,
        "features": Message::features()
    })
}

pub fn serve(
    input: &mut impl Read,
    output: &mut impl Write,
    control: &Controller,
    hello: Value,
) -> io::Result<u8> {
    let mut greeted = false;
    loop {
        let value = match read_frame(input) {
            Ok(Some(value)) => value,
            Ok(None) => return Ok(0),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                ) =>
            {
                write_frame(
                    output,
                    &Response::error(None, "invalid_frame", error.to_string(), 126),
                )?;
                return Ok(126);
            }
            Err(error) => return Err(error),
        };
        let id = value.get("id").and_then(Value::as_u64);
        let request: Request = match serde_json::from_value(value) {
            Ok(request) => request,
            Err(error) => {
                write_frame(
                    output,
                    &Response::error(id, "invalid_request", error.to_string(), 126),
                )?;
                if !greeted {
                    return Ok(126);
                }
                continue;
            }
        };
        match request.message {
            Message::Hello { proto } if !greeted => {
                if proto != PROTOCOL_VERSION {
                    write_frame(
                        output,
                        &Response::error(
                            Some(request.id),
                            "unsupported_version",
                            format!("only proto={PROTOCOL_VERSION} is supported"),
                            126,
                        ),
                    )?;
                    return Ok(126);
                }
                write_frame(
                    output,
                    &Response::new(request.id, "hello_ok", hello.clone()),
                )?;
                greeted = true;
            }
            Message::Hello { .. } => write_frame(
                output,
                &Response::error(
                    Some(request.id),
                    "unexpected_hello",
                    "hello has already completed",
                    126,
                ),
            )?,
            _ if !greeted => {
                write_frame(
                    output,
                    &Response::error(
                        Some(request.id),
                        "hello_required",
                        "the first request must be hello",
                        126,
                    ),
                )?;
                return Ok(126);
            }
            _ => write_frame(output, &control.handle(request))?,
        }
    }
}
