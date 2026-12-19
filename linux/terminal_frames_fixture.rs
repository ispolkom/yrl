//! A local test process, not a Cargo product target or part of the DEB.
#[path = "../crates/yrl/src/bin/desktop_terminal_frames/mod.rs"]
mod frames;

use frames::{write_event, Command, CommandHeader, Event, COMMAND_HEADER, MAX_INPUT, MAX_OUTPUT};
use std::io::{self, Read, Write};

fn run() -> Option<()> {
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    let mut buffer = [0; MAX_INPUT];
    for step in 0..4 {
        let mut head = [0; COMMAND_HEADER];
        input.read_exact(&mut head).ok()?;
        let header = CommandHeader::parse(head).ok()?;
        let bytes = &mut buffer[..header.payload_len()];
        input.read_exact(bytes).ok()?;
        match (step, header.decode(bytes).ok()?) {
            (0, Command::Open { rows: 24, cols: 80 }) => {}
            (1, Command::Input(bytes)) if bytes == "й".as_bytes() => {}
            (
                2,
                Command::Resize {
                    rows: 1000,
                    cols: 1,
                },
            ) => {}
            (3, Command::Close) => {}
            _ => return None,
        }
    }
    let mut trailing = [0];
    if input.read(&mut trailing).ok()? != 0 {
        return None;
    }
    write_event(&mut out, Event::Output(b"authenticated\n\x14\0\0")).ok()?;
    write_event(&mut out, Event::Output(&[b'x'; MAX_OUTPUT])).ok()?;
    write_event(&mut out, Event::Exit(-123)).ok()?;
    write_event(&mut out, Event::Failed).ok()?;
    write_event(&mut out, Event::Lost).ok()?;
    out.flush().ok()
}

fn main() -> std::process::ExitCode {
    if run().is_some() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}
