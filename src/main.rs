use password_strength_auditor::{AuditOptions, AuditReport, CharacterClasses, audit, sha1};
use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const MAX_PASSWORD_BYTES: usize = 4096;

#[derive(Debug, Eq, PartialEq)]
enum Command {
    Audit {
        common_passwords: Option<PathBuf>,
        breach_hashes: Option<PathBuf>,
    },
    Help,
    Version,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            eprintln!("Try '--help' for usage.");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<(), String> {
    let command = parse_args(env::args().skip(1))?;
    let (common_passwords, breach_hashes) = match command {
        Command::Help => {
            print_help();
            return Ok(());
        }
        Command::Version => {
            println!("password-strength-auditor {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Command::Audit {
            common_passwords,
            breach_hashes,
        } => (common_passwords, breach_hashes),
    };

    let password = read_password()?;
    let mut options = AuditOptions::default();
    if let Some(path) = common_passwords {
        load_common_passwords(&path, &mut options)?;
    }

    let breach_checked = breach_hashes.is_some();
    if let Some(path) = breach_hashes {
        let digest = sha1::hex_digest(password.as_bytes());
        options.breached = breach_hash_matches(&path, &digest)?;
    }

    let report = audit(&password, &options);
    print_report(&report, breach_checked);
    Ok(())
}

fn parse_args<I>(args: I) -> Result<Command, String>
where
    I: IntoIterator<Item = String>,
{
    let mut args = args.into_iter();
    let mut common_passwords = None;
    let mut breach_hashes = None;

    while let Some(argument) = args.next() {
        match argument.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "--common-passwords" => {
                let path = args
                    .next()
                    .ok_or("--common-passwords requires a file path".to_string())?;
                common_passwords = Some(PathBuf::from(path));
            }
            "--breach-hashes" => {
                let path = args
                    .next()
                    .ok_or("--breach-hashes requires a file path".to_string())?;
                breach_hashes = Some(PathBuf::from(path));
            }
            _ if argument.starts_with('-') => {
                return Err(format!("unknown option: {argument}"));
            }
            _ => {
                return Err(
                    "passwords must be provided on stdin, not as command-line arguments"
                        .to_string(),
                );
            }
        }
    }

    Ok(Command::Audit {
        common_passwords,
        breach_hashes,
    })
}

fn read_password() -> Result<String, String> {
    let stdin = io::stdin();
    let mut password = String::new();
    let bytes_read = stdin
        .lock()
        .read_line(&mut password)
        .map_err(|error| format!("could not read password from stdin: {error}"))?;
    if bytes_read == 0 {
        return Err("no password received on stdin".to_string());
    }
    if password.ends_with('\n') {
        password.pop();
        if password.ends_with('\r') {
            password.pop();
        }
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(format!(
            "password exceeds the {MAX_PASSWORD_BYTES}-byte input limit"
        ));
    }
    Ok(password)
}

fn load_common_passwords(path: &Path, options: &mut AuditOptions) -> Result<(), String> {
    let file =
        File::open(path).map_err(|error| format!("could not open {}: {error}", path.display()))?;
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|error| {
            format!(
                "could not read {} at line {}: {error}",
                path.display(),
                index + 1
            )
        })?;
        if !line.is_empty() {
            options.add_common_password(&line);
        }
    }
    Ok(())
}

fn breach_hash_matches(path: &Path, digest: &str) -> Result<bool, String> {
    let file =
        File::open(path).map_err(|error| format!("could not open {}: {error}", path.display()))?;
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|error| {
            format!(
                "could not read {} at line {}: {error}",
                path.display(),
                index + 1
            )
        })?;
        let candidate = line.trim();
        if candidate.is_empty() {
            continue;
        }
        if candidate.len() != 40 || !candidate.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(format!(
                "invalid SHA-1 hash in {} at line {}",
                path.display(),
                index + 1
            ));
        }
        if candidate.eq_ignore_ascii_case(digest) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn print_report(report: &AuditReport, breach_checked: bool) {
    println!(
        "Score: {}/4 ({})",
        report.score.value(),
        report.score.label()
    );
    println!(
        "Entropy estimate: {:.1} bits (pattern-adjusted, not a guarantee)",
        report.entropy_bits
    );
    println!("Length: {} characters", report.length);
    println!(
        "Character classes: {}",
        class_labels(report.classes).join(", ")
    );
    println!(
        "Common password: {}",
        if report.common_password { "yes" } else { "no" }
    );
    println!(
        "Breach list: {}",
        if !breach_checked {
            "not checked"
        } else if report.breach_match {
            "MATCH"
        } else {
            "no match"
        }
    );
    println!("Feedback:");
    for item in &report.feedback {
        println!("- {item}");
    }
}

fn class_labels(classes: CharacterClasses) -> Vec<&'static str> {
    let mut labels = Vec::new();
    if classes.lowercase {
        labels.push("lowercase");
    }
    if classes.uppercase {
        labels.push("uppercase");
    }
    if classes.digit {
        labels.push("digit");
    }
    if classes.symbol {
        labels.push("symbol");
    }
    if classes.unicode {
        labels.push("unicode");
    }
    if labels.is_empty() {
        labels.push("none");
    }
    labels
}

fn print_help() {
    println!("Password Strength Auditor");
    println!();
    println!("Usage: password-strength-auditor [OPTIONS] < password.txt");
    println!();
    println!("Reads one password from stdin and never prints it.");
    println!();
    println!("Options:");
    println!("  --common-passwords <PATH>  Additional newline-delimited common passwords");
    println!("  --breach-hashes <PATH>     Newline-delimited unsalted SHA-1 hashes to check");
    println!("  -h, --help                 Print help");
    println!("  -V, --version              Print version");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_audit_options() {
        let command = parse_args([
            "--common-passwords".to_string(),
            "common.txt".to_string(),
            "--breach-hashes".to_string(),
            "hashes.txt".to_string(),
        ])
        .unwrap();
        assert_eq!(
            command,
            Command::Audit {
                common_passwords: Some(PathBuf::from("common.txt")),
                breach_hashes: Some(PathBuf::from("hashes.txt")),
            }
        );
    }

    #[test]
    fn rejects_positional_passwords() {
        let error = parse_args(["password".to_string()]).unwrap_err();
        assert!(error.contains("stdin"));
    }

    #[test]
    fn rejects_unknown_options() {
        let error = parse_args(["--unknown".to_string()]).unwrap_err();
        assert!(error.contains("unknown option"));
    }
}
