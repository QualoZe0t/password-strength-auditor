# Password Strength Auditor

A defensive Rust command-line tool that estimates password strength and explains obvious weaknesses. It does not crack passwords or access accounts.

The auditor checks length, character classes, common passwords, repeated patterns, and sequential patterns. It can also compare a local SHA-1 digest against an optional breach-hash file. It makes no network requests and does not store or print the password.

## Build

```sh
cargo build --release
```

## Usage

Passwords are read from stdin rather than command-line arguments, which avoids exposing them in process listings. The Bash example below also avoids placing the password directly in shell history.

```sh
printf '%s\n' 'example-only-not-a-real-password' | ./target/release/password-strength-auditor
```

In Bash, you can disable terminal echo while reading a real password:

```sh
read -rsp 'Password: ' password; echo
printf '%s\n' "$password" | ./target/release/password-strength-auditor
unset password
```

The tool accepts one line of up to 4096 bytes. It exits with status `0` after completing an audit and status `2` for invalid arguments or input/output errors.

### Options

| Option | Purpose |
| --- | --- |
| `--common-passwords <PATH>` | Add newline-delimited passwords to the built-in common-password list. Matching is case-insensitive. |
| `--breach-hashes <PATH>` | Check the password's unsalted SHA-1 digest against newline-delimited, 40-character hexadecimal hashes. |
| `-h`, `--help` | Print usage. |
| `-V`, `--version` | Print the version. |

Example with both optional files:

```sh
printf '%s\n' 'example-only-not-a-real-password' | ./target/release/password-strength-auditor \
  --common-passwords ./common-passwords.txt \
  --breach-hashes ./breach-sha1.txt
```

SHA-1 is used only to compare against existing breach-corpus hashes. Do not use SHA-1 or this tool for password storage; use a password hashing function such as Argon2id for that purpose.

## Scoring

| Score | Label | Pattern-adjusted entropy estimate |
| --- | --- | --- |
| 0 | Very weak | Below 25 bits, or a common/breached password |
| 1 | Weak | 25–39 bits |
| 2 | Fair | 40–59 bits |
| 3 | Good | 60–79 bits |
| 4 | Strong | 80 bits or more |

Passwords shorter than eight characters are always very weak. Length caps also apply below twelve characters, and common or breached passwords always receive score zero.

The entropy value is a rough educational estimate, not a guarantee or a measured cracking time. It assumes a character-pool model, reduces the effective length for some repeated or sequential patterns, and cannot model every human password choice. Length and uniqueness matter more than predictable substitutions such as `p@ssw0rd`.

## Library

The crate exposes the auditor separately from the CLI:

```rust
use password_strength_auditor::{AuditOptions, audit};

let report = audit("example-only-not-a-real-password", &AuditOptions::default());
println!("{}/4", report.score.value());
```

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

The implementation uses only the Rust standard library. Unit tests cover scoring, patterns, Unicode length, and SHA-1 test vectors; integration tests exercise the compiled CLI.
