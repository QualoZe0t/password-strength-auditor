use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_FILE_ID: AtomicUsize = AtomicUsize::new(0);

struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn new(contents: &str) -> Self {
        let id = NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "password-strength-auditor-{}-{id}.txt",
            std::process::id()
        ));
        fs::write(&path, contents).unwrap();
        Self { path }
    }

    fn path(&self) -> &str {
        self.path.to_str().unwrap()
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn run_cli(args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_password-strength-auditor"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn help_describes_stdin_input() {
    let output = run_cli(&["--help"], "");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Usage:"));
    assert!(stdout.contains("--breach-hashes"));
    assert!(stdout.contains("stdin"));
}

#[test]
fn audits_stdin_without_echoing_password() {
    let password = "voltage-horizon-7412!-orbit";
    let output = run_cli(&[], &format!("{password}\n"));
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Score: 4/4 (Strong)"));
    assert!(!stdout.contains(password));
}

#[test]
fn rejects_password_as_an_argument() {
    let output = run_cli(&["password"], "");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("stdin"));
}

#[test]
fn detects_built_in_common_password() {
    let output = run_cli(&[], "PaSsWoRd\n");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Score: 0/4 (Very weak)"));
    assert!(stdout.contains("Common password: yes"));
}

#[test]
fn checks_additional_common_password_file() {
    let password = "voltage-horizon-7412!-orbit";
    let file = TempFile::new(&format!("{password}\n"));
    let output = run_cli(
        &["--common-passwords", file.path()],
        &format!("{password}\n"),
    );
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Common password: yes"));
    assert!(stdout.contains("Score: 0/4 (Very weak)"));
}

#[test]
fn checks_breach_hash_file() {
    let file = TempFile::new("a9993e364706816aba3e25717850c26c9cd0d89d\n");
    let output = run_cli(&["--breach-hashes", file.path()], "abc\n");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Breach list: MATCH"));
    assert!(stdout.contains("Score: 0/4 (Very weak)"));
}

#[test]
fn reports_when_breach_hash_does_not_match() {
    let file = TempFile::new("0000000000000000000000000000000000000000\n");
    let output = run_cli(
        &["--breach-hashes", file.path()],
        "voltage-horizon-7412!-orbit\n",
    );
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Breach list: no match"));
    assert!(stdout.contains("Score: 4/4 (Strong)"));
}

#[test]
fn rejects_invalid_breach_hashes() {
    let file = TempFile::new("not-a-hash\n");
    let output = run_cli(&["--breach-hashes", file.path()], "abc\n");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("invalid SHA-1 hash"));
    assert!(stderr.contains("line 1"));
}
