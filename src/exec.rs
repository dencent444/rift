use crate::output::Output;
use std::io::Read;
/// Helpers for running external attack tools.
///
/// Contract:
/// - Each invocation runs in an isolated temp directory to prevent stale output files
///   from being mistaken for new results.
/// - Hard timeout: processes that don't finish within the limit are killed.
/// - Output is captured and limited to MAX_OUTPUT_BYTES; excess is truncated.
/// - Exit code is always checked and surfaced to the caller.
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const DEFAULT_TIMEOUT_SECS: u64 = 300; // 5 minutes
pub const MAX_OUTPUT_BYTES: usize = 512 * 1024; // 512 KiB per stream

/// Result of an exec attempt.
pub struct ExecResult {
    pub ran: bool,
    pub exit_ok: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// Working directory used for this run.
    pub work_dir: PathBuf,
}

impl ExecResult {
    fn not_ran(reason: &str) -> Self {
        ExecResult {
            ran: false,
            exit_ok: false,
            exit_code: None,
            stdout: String::new(),
            stderr: reason.to_string(),
            work_dir: PathBuf::new(),
        }
    }
}

/// Check whether a tool binary exists in PATH.
pub fn tool_available(name: &str) -> bool {
    which(name).is_some()
}

fn which(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|p| p.is_file())
    })
}

/// Run a command with timeout, output limits, and an isolated working directory.
///
/// If the tool is not found, prints the command and returns `ran: false`.
/// If the process exceeds `timeout_secs`, it is killed.
/// stdout/stderr are capped at MAX_OUTPUT_BYTES each.
pub fn run_tool(program: &str, args: &[&str], out: &Output) -> ExecResult {
    run_tool_with_timeout(program, args, out, DEFAULT_TIMEOUT_SECS)
}

pub fn run_tool_with_timeout(
    program: &str,
    args: &[&str],
    out: &Output,
    timeout_secs: u64,
) -> ExecResult {
    if !tool_available(program) {
        out.warn(&format!(
            "Tool not found: {} - install it or run manually:",
            program
        ));
        out.info(&format!("  {} {}", program, args.join(" ")));
        return ExecResult::not_ran("tool not in PATH");
    }

    // Create an isolated working directory for this run so that stale output files
    // from a previous run are never confused with this run's results.
    let work_dir = match create_work_dir(program) {
        Ok(d) => d,
        Err(e) => {
            out.err(&format!("Failed to create work dir for {}: {}", program, e));
            return ExecResult::not_ran("work dir creation failed");
        }
    };

    out.info(&format!(
        "Running: {} {} (workdir: {})",
        program,
        args.join(" "),
        work_dir.display()
    ));

    let stdout_path = work_dir.join("stdout.log");
    let stderr_path = work_dir.join("stderr.log");
    let stdout_file = match std::fs::File::create(&stdout_path) {
        Ok(file) => file,
        Err(e) => return ExecResult::not_ran(&e.to_string()),
    };
    let stderr_file = match std::fs::File::create(&stderr_path) {
        Ok(file) => file,
        Err(e) => return ExecResult::not_ran(&e.to_string()),
    };
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(&work_dir)
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            out.err(&format!("Failed to spawn {}: {}", program, e));
            return ExecResult::not_ran(&e.to_string());
        }
    };

    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let exit_ok = status.success();
                let exit_code = status.code();

                if !exit_ok {
                    out.warn(&format!("{} exited with code {:?}", program, exit_code));
                }

                let stdout = read_limited(&stdout_path, MAX_OUTPUT_BYTES).unwrap_or_default();
                let stderr = read_limited(&stderr_path, MAX_OUTPUT_BYTES).unwrap_or_default();

                for line in stdout.lines() {
                    out.info(line);
                }
                for line in stderr.lines() {
                    out.warn(line);
                }

                return ExecResult {
                    ran: true,
                    exit_ok,
                    exit_code,
                    stdout,
                    stderr,
                    work_dir,
                };
            }
            Err(e) => {
                out.err(&format!("I/O error reading {} output: {}", program, e));
                return ExecResult::not_ran(&e.to_string());
            }
            Ok(None) if started.elapsed() >= Duration::from_secs(timeout_secs) => {
                out.err(&format!("{} timed out after {}s", program, timeout_secs));
                #[cfg(unix)]
                let _ = std::process::Command::new("kill")
                    .args(["-KILL", "--", &format!("-{}", child.id())])
                    .status();
                let _ = child.kill();
                let _ = child.wait();
                return ExecResult::not_ran("process timed out");
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// Return the path of a fresh isolated work directory for the given tool name.
/// Each call generates a unique directory under `/tmp/rift-runs/`.
pub fn isolated_work_dir(tool: &str) -> PathBuf {
    create_work_dir(tool).unwrap_or_else(|_| std::env::temp_dir().join("rift-runs"))
}

/// Create a fresh temporary directory named after the tool.
fn create_work_dir(tool: &str) -> std::io::Result<PathBuf> {
    use rand::RngCore;
    let root = std::env::temp_dir().join("rift-runs");
    std::fs::create_dir_all(&root)?;
    for _ in 0..8 {
        let random = rand::rngs::OsRng.next_u64();
        let path = root.join(format!("{}-{:016x}", sanitize_name(tool), random));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "cannot create unique work dir",
    ))
}

pub fn create_private_work_dir(tool: &str) -> std::io::Result<PathBuf> {
    create_work_dir(tool)
}

/// Resolve a loot file path under the chosen output directory (default cwd),
/// creating the directory. Recovered secrets land with the rest of the scan
/// output instead of wherever the user happened to `cd`.
pub fn loot_path(output_dir: Option<&str>, filename: &str) -> std::io::Result<PathBuf> {
    let dir = output_dir.unwrap_or(".");
    std::fs::create_dir_all(dir)?;
    Ok(std::path::Path::new(dir).join(filename))
}

/// Age after which a leftover scratch directory is considered stale.
const STALE_WORK_DIR_SECS: u64 = 3600;

/// Remove leftover per-run scratch directories from earlier invocations.
/// secretsdump dumps, PFX files and tool logs accumulate in `/tmp/rift-runs/`;
/// purge the stale ones at startup so recovered secrets do not persist. Only
/// directories older than STALE_WORK_DIR_SECS are removed, so a concurrently
/// running rift instance's fresh artifacts are left intact.
pub fn purge_stale_work_dirs() {
    let root = std::env::temp_dir().join("rift-runs");
    let entries = match std::fs::read_dir(&root) {
        Ok(e) => e,
        Err(_) => return,
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|mtime| now.duration_since(mtime).ok())
            .map(|age| age.as_secs() >= STALE_WORK_DIR_SECS)
            .unwrap_or(true); // unreadable mtime -> treat as stale
        if stale {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn sanitize_name(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn read_limited(path: &std::path::Path, max: usize) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut bytes = Vec::with_capacity(max.min(8192));
    file.by_ref()
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)?;
    let truncated = bytes.len() > max;
    bytes.truncate(max);
    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    if truncated {
        text.push_str("...[truncated; full output in workdir]");
    }
    Ok(text)
}

/// Print a command for manual execution.
pub fn print_cmd(program: &str, args: &[&str], out: &Output) {
    out.finding("  Command:", &format!("{} {}", program, args.join(" ")));
}

/// List of impacket tool names to try (impacket-X or X.py).
pub fn impacket_name(tool: &str) -> String {
    let prefixed = format!("impacket-{}", tool);
    if tool_available(&prefixed) {
        prefixed
    } else {
        format!("{}.py", tool)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_inside_utf8_without_panicking() {
        let dir = create_work_dir("utf8-test").unwrap();
        let path = dir.join("output");
        std::fs::write(&path, "€".repeat(174_763)).unwrap();
        let text = read_limited(&path, MAX_OUTPUT_BYTES).unwrap();
        assert!(text.ends_with("...[truncated; full output in workdir]"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn timeout_stops_child_process_group() {
        use rand::RngCore;
        let marker = std::env::temp_dir().join(format!(
            "rift-exec-timeout-{:016x}",
            rand::rngs::OsRng.next_u64()
        ));
        let script = format!("sleep 2; touch '{}'", marker.display());
        let result = run_tool_with_timeout("sh", &["-c", &script], &Output::new(true), 1);
        assert!(!result.exit_ok);
        std::thread::sleep(Duration::from_millis(1400));
        assert!(
            !marker.exists(),
            "descendant survived the process-group timeout"
        );
        let _ = std::fs::remove_file(marker);
    }
}
