//! Host key verification against OpenSSH `known_hosts` files.
//!
//! Supports plain and hashed (`|1|salt|hash`) host names, `*`/`?` wildcards, `!` negation,
//! the `[host]:port` form for non-standard ports and the `@revoked` marker. Lines this
//! parser does not understand (including `@cert-authority`) are skipped instead of making
//! the whole file unusable.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use log::debug;
use russh::keys::{Algorithm, PublicKey};
use std::fs;
use std::path::{Path, PathBuf};

const DEFAULT_SSH_PORT: u16 = 22;
const REVOKED: &str = "@revoked";
const HASHED_PREFIX: &str = "|1|";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum HostKeyStatus {
    /// The key is recorded for the host.
    Known,
    /// No key of this type is recorded for the host.
    Unknown,
    /// A different key of the same type is recorded for the host.
    Changed { path: PathBuf, line: usize },
    /// The key is marked `@revoked`.
    Revoked { path: PathBuf, line: usize },
}

/// Checks the server's host key against every given `known_hosts` file.
pub(super) fn check(files: &[PathBuf], host: &str, port: u16, key: &PublicKey) -> HostKeyStatus {
    let name = lookup_name(host, port);
    let mut known = false;
    let mut changed = None;

    for (path, entry) in entries_for(files, &name) {
        let same_key = entry.key.key_data() == key.key_data();

        match entry.marker {
            Some(REVOKED) if same_key => {
                return HostKeyStatus::Revoked {
                    path,
                    line: entry.line,
                };
            }
            Some(_) => {}
            None if same_key => known = true,
            None if same_key_type(&entry.key.algorithm(), &key.algorithm()) => {
                changed.get_or_insert((path, entry.line));
            }
            None => {}
        }
    }

    match (known, changed) {
        (true, _) => HostKeyStatus::Known,
        (false, Some((path, line))) => HostKeyStatus::Changed { path, line },
        (false, None) => HostKeyStatus::Unknown,
    }
}

/// Key algorithms recorded for the host, so key exchange can prefer a key that can be verified.
pub(super) fn known_algorithms(files: &[PathBuf], host: &str, port: u16) -> Vec<Algorithm> {
    let name = lookup_name(host, port);
    let mut algorithms: Vec<Algorithm> = Vec::new();

    for (_, entry) in entries_for(files, &name) {
        let algorithm = entry.key.algorithm();
        if entry.marker.is_none() && !algorithms.contains(&algorithm) {
            algorithms.push(algorithm);
        }
    }

    algorithms
}

/// RSA keys are one key type whatever hash their signatures use.
pub(super) fn same_key_type(a: &Algorithm, b: &Algorithm) -> bool {
    matches!((a, b), (Algorithm::Rsa { .. }, Algorithm::Rsa { .. })) || a == b
}

struct Entry {
    line: usize,
    marker: Option<&'static str>,
    key: PublicKey,
}

fn entries_for(files: &[PathBuf], name: &str) -> Vec<(PathBuf, Entry)> {
    files
        .iter()
        .filter_map(|path| fs::read_to_string(path).ok().map(|content| (path, content)))
        .flat_map(|(path, content)| {
            parse_matching(&content, name)
                .into_iter()
                .map(|entry| (path.clone(), entry))
                .collect::<Vec<_>>()
        })
        .collect()
}

fn parse_matching(content: &str, name: &str) -> Vec<Entry> {
    content
        .lines()
        .enumerate()
        .filter_map(|(index, line)| parse_line(index + 1, line, name))
        .collect()
}

fn parse_line(line_number: usize, line: &str, name: &str) -> Option<Entry> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }

    let mut fields = line.split_whitespace();
    let mut hosts = fields.next()?;
    let marker = if hosts.starts_with('@') {
        let marker = match hosts {
            REVOKED => REVOKED,
            // @cert-authority lines vouch for host certificates, which are not supported.
            _ => return None,
        };
        hosts = fields.next()?;
        Some(marker)
    } else {
        None
    };

    if !hosts_match(hosts, name) {
        return None;
    }

    let key_type = fields.next()?;
    let key_data = fields.next()?;
    match PublicKey::from_openssh(&format!("{key_type} {key_data}")) {
        Ok(key) => Some(Entry {
            line: line_number,
            marker,
            key,
        }),
        Err(err) => {
            debug!("Skipping unreadable known_hosts entry on line {line_number}: {err}");
            None
        }
    }
}

/// The name OpenSSH records a host under: `host`, or `[host]:port` for other ports.
fn lookup_name(host: &str, port: u16) -> String {
    let host = host.to_ascii_lowercase();
    if port == DEFAULT_SSH_PORT {
        host
    } else {
        format!("[{host}]:{port}")
    }
}

fn hosts_match(patterns: &str, name: &str) -> bool {
    let mut matched = false;

    for pattern in patterns.split(',') {
        if let Some(hashed) = pattern.strip_prefix(HASHED_PREFIX) {
            matched |= hashed_name_matches(hashed, name);
        } else if let Some(negated) = pattern.strip_prefix('!') {
            if wildcard_match(&negated.to_ascii_lowercase(), name) {
                return false;
            }
        } else {
            matched |= wildcard_match(&pattern.to_ascii_lowercase(), name);
        }
    }

    matched
}

/// Matches `salt|hash` from a `|1|salt|hash` entry: HMAC-SHA1 of the name keyed by the salt.
fn hashed_name_matches(salt_and_hash: &str, name: &str) -> bool {
    let Some((salt, hash)) = salt_and_hash.split_once('|') else {
        return false;
    };
    let (Ok(salt), Ok(hash)) = (BASE64.decode(salt), BASE64.decode(hash)) else {
        return false;
    };

    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &salt);
    ring::hmac::verify(&key, name.as_bytes(), &hash).is_ok()
}

/// Glob match with `*` (any run of characters) and `?` (one character).
pub(super) fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern = pattern.as_bytes();
    let text = text.as_bytes();
    let (mut p, mut t) = (0, 0);
    let mut backtrack: Option<(usize, usize)> = None;

    while t < text.len() {
        match pattern.get(p) {
            Some(b'*') => {
                backtrack = Some((p, t));
                p += 1;
            }
            Some(&c) if c == b'?' || c == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match backtrack {
                Some((star, matched)) => {
                    p = star + 1;
                    t = matched + 1;
                    backtrack = Some((star, matched + 1));
                }
                None => return false,
            },
        }
    }

    pattern[p..].iter().all(|&c| c == b'*')
}

/// `~/.ssh/known_hosts` and its global counterparts, as OpenSSH reads them by default.
pub(super) fn default_files(home: Option<&Path>) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if let Some(home) = home {
        files.push(home.join(".ssh/known_hosts"));
        files.push(home.join(".ssh/known_hosts2"));
    }
    files.push(PathBuf::from("/etc/ssh/ssh_known_hosts"));
    files.push(PathBuf::from("/etc/ssh/ssh_known_hosts2"));
    files
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    // github.com's published host keys.
    const ED25519: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    const ECDSA: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=";
    // A different ed25519 key.
    const OTHER_ED25519: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGvXkKp1eE1aYQ8V+Jm7DBVb2NwqJZ0Q2eO6lYV0q0ZK";

    fn key(line: &str) -> PublicKey {
        PublicKey::from_openssh(line).unwrap()
    }

    fn file(content: &str) -> (NamedTempFile, Vec<PathBuf>) {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(content.as_bytes()).unwrap();
        let path = file.path().to_path_buf();
        (file, vec![path])
    }

    fn hashed(name: &str) -> String {
        let salt = [7u8; 20];
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &salt);
        let tag = ring::hmac::sign(&key, name.as_bytes());
        format!("|1|{}|{}", BASE64.encode(salt), BASE64.encode(tag.as_ref()))
    }

    #[test]
    fn accepts_a_recorded_key() {
        let (_f, files) = file(&format!("github.com {ED25519}\n"));
        assert_eq!(
            check(&files, "github.com", 22, &key(ED25519)),
            HostKeyStatus::Known
        );
    }

    #[test]
    fn matches_host_names_case_insensitively() {
        let (_f, files) = file(&format!("GitHub.com {ED25519}\n"));
        assert_eq!(
            check(&files, "github.COM", 22, &key(ED25519)),
            HostKeyStatus::Known
        );
    }

    #[test]
    fn accepts_a_hashed_host_name() {
        let (_f, files) = file(&format!("{} {ED25519}\n", hashed("github.com")));
        assert_eq!(
            check(&files, "github.com", 22, &key(ED25519)),
            HostKeyStatus::Known
        );
        assert_eq!(
            check(&files, "gitlab.com", 22, &key(ED25519)),
            HostKeyStatus::Unknown
        );
    }

    #[test]
    fn uses_bracketed_names_for_other_ports() {
        let (_f, files) = file(&format!("[git.example.com]:2222 {ED25519}\n"));
        assert_eq!(
            check(&files, "git.example.com", 2222, &key(ED25519)),
            HostKeyStatus::Known
        );
        assert_eq!(
            check(&files, "git.example.com", 22, &key(ED25519)),
            HostKeyStatus::Unknown
        );
    }

    #[test]
    fn honors_wildcards_and_negation() {
        let (_f, files) = file(&format!("*.example.com,!bad.example.com {ED25519}\n"));
        assert_eq!(
            check(&files, "git.example.com", 22, &key(ED25519)),
            HostKeyStatus::Known
        );
        assert_eq!(
            check(&files, "bad.example.com", 22, &key(ED25519)),
            HostKeyStatus::Unknown
        );
    }

    #[test]
    fn reports_a_changed_key_of_the_same_type() {
        let (_f, files) = file(&format!("# comment\n\ngithub.com {OTHER_ED25519}\n"));
        assert_eq!(
            check(&files, "github.com", 22, &key(ED25519)),
            HostKeyStatus::Changed {
                path: files[0].clone(),
                line: 3,
            }
        );
    }

    #[test]
    fn a_matching_line_wins_over_a_different_key_of_the_same_type() {
        let (_f, files) = file(&format!(
            "github.com {OTHER_ED25519}\ngithub.com {ED25519}\n"
        ));
        assert_eq!(
            check(&files, "github.com", 22, &key(ED25519)),
            HostKeyStatus::Known
        );
    }

    #[test]
    fn a_key_of_another_type_is_unknown_not_changed() {
        let (_f, files) = file(&format!("github.com {ECDSA}\n"));
        assert_eq!(
            check(&files, "github.com", 22, &key(ED25519)),
            HostKeyStatus::Unknown
        );
    }

    #[test]
    fn rejects_revoked_keys() {
        let (_f, files) = file(&format!("github.com {ED25519}\n@revoked * {ED25519}\n"));
        assert_eq!(
            check(&files, "github.com", 22, &key(ED25519)),
            HostKeyStatus::Revoked {
                path: files[0].clone(),
                line: 2,
            }
        );
    }

    #[test]
    fn skips_lines_it_cannot_read() {
        let (_f, files) = file(&format!(
            "@cert-authority *.example.com {ECDSA}\ngithub.com ssh-ed25519 not-base64!\ngithub.com\tssh-ed25519  {}\n",
            ED25519.split_whitespace().nth(1).unwrap()
        ));
        assert_eq!(
            check(&files, "github.com", 22, &key(ED25519)),
            HostKeyStatus::Known
        );
    }

    #[test]
    fn missing_files_mean_unknown() {
        let files = vec![PathBuf::from("/nonexistent/known_hosts")];
        assert_eq!(
            check(&files, "github.com", 22, &key(ED25519)),
            HostKeyStatus::Unknown
        );
    }

    #[test]
    fn lists_recorded_algorithms_once() {
        let (_f, files) = file(&format!(
            "github.com {ECDSA}\ngithub.com {ED25519}\ngithub.com {OTHER_ED25519}\n@revoked github.com {OTHER_ED25519}\n"
        ));
        assert_eq!(
            known_algorithms(&files, "github.com", 22),
            vec![key(ECDSA).algorithm(), Algorithm::Ed25519]
        );
    }

    #[test]
    fn wildcard_matching() {
        assert!(wildcard_match("*", "anything"));
        assert!(wildcard_match("git?ub.com", "github.com"));
        assert!(wildcard_match("*.com", "github.com"));
        assert!(wildcard_match("g*b*.com", "github.com"));
        assert!(!wildcard_match("*.org", "github.com"));
        assert!(!wildcard_match("github", "github.com"));
    }
}
