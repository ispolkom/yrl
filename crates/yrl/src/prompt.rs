//! Reading a password: from the terminal without echo, or from the first line of a pipe. Never from an argument or the environment (both are visible to other programs).
use std::io::{BufRead, IsTerminal, Write};
use std::process::{Command, Stdio};

fn set_echo(enable: bool) -> std::io::Result<()> {
    let status = Command::new("stty")
        .arg(if enable { "echo" } else { "-echo" })
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other("terminal echo could not be changed"))
    }
}

fn read_terminal<T>(
    mut echo: impl FnMut(bool) -> std::io::Result<()>,
    read: impl FnOnce() -> std::io::Result<T>,
) -> std::io::Result<T> {
    // A failed mode change must never fall back to reading with echo enabled.
    echo(false)?;
    let result = read();
    let restore = echo(true);
    let value = result?;
    restore?;
    Ok(value)
}

pub fn read_password(prompt: &str) -> std::io::Result<Vec<u8>> {
    let stdin = std::io::stdin();
    let mut line = zeroize::Zeroizing::new(String::new());
    let mut read = || stdin.lock().read_line(&mut line);
    if stdin.is_terminal() {
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
        let result = read_terminal(set_echo, read);
        eprintln!();
        result?;
    } else {
        read()?;
    }
    Ok(line.trim_end_matches(['\r', '\n']).as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, io::Error};

    #[test]
    fn refuses_to_read_when_echo_cannot_be_disabled() {
        let calls = RefCell::new(Vec::new());
        let res = read_terminal(
            |enable| {
                calls.borrow_mut().push(enable);
                Err(Error::other("synthetic stty failure"))
            },
            || -> std::io::Result<()> { panic!("read callback ran without echo protection") },
        );
        assert!(res.is_err());
        assert_eq!(*calls.borrow(), [false]);
    }

    #[test]
    fn restores_echo_even_if_read_fails() {
        let calls = RefCell::new(Vec::new());
        let res = read_terminal(
            |enable| { calls.borrow_mut().push(enable); Ok(()) },
            || Err::<(), _>(Error::other("synthetic read failure")),
        );
        assert!(res.is_err());
        assert_eq!(*calls.borrow(), [false, true]);
    }

    #[test]
    fn successful_terminal_read_is_preserved() {
        let res = read_terminal(|_| Ok(()), || Ok(42));
        assert!(matches!(res, Ok(42)));
    }
}
