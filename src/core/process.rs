//! Subprocesses with a deadline, and the running-process list.

use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{bail, Context as _, Result};

/// Run `command` to completion, or kill it and fail once `timeout` passes.
pub fn output_within(command: &mut Command, timeout: Duration) -> Result<Output> {
    let program = command.get_program().to_string_lossy().into_owned();
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting {program}"))?;
    let pid = child.id();
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = send.send(child.wait_with_output());
    });
    match receive.recv_timeout(timeout) {
        Ok(output) => output.with_context(|| format!("waiting for {program}")),
        Err(_) => {
            if let Some(pid) = rustix::process::Pid::from_raw(pid as i32) {
                let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
            }
            bail!("{program} did not finish within {}s", timeout.as_secs())
        }
    }
}

/// The executable path of every running process, from `ps`.
pub fn running_commands() -> Result<Vec<String>> {
    let output = output_within(
        Command::new("/bin/ps").args(["-axo", "comm="]),
        Duration::from_secs(10),
    )?;
    if !output.status.success() {
        bail!(
            "ps failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| line.trim().to_owned())
        .filter(|line| !line.is_empty())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_past_its_deadline_is_killed_and_fails() {
        let started = std::time::Instant::now();
        let error = output_within(
            Command::new("/bin/sleep").arg("30"),
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert!(error.to_string().contains("did not finish"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn the_process_list_includes_this_test() {
        let commands = running_commands().unwrap();
        let me = std::env::current_exe().unwrap();
        let name = me.file_name().unwrap().to_string_lossy();
        assert!(
            commands
                .iter()
                .any(|command| command.ends_with(name.as_ref())),
            "{name} not in {} processes",
            commands.len()
        );
    }
}
