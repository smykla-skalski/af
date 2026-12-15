//! SSH transport for libgit2, built on russh.
//!
//! Connection settings come from `~/.ssh/config` (`HostName`, `Port`, `User`,
//! `IdentityAgent`, `IdentityFile`, `IdentitiesOnly`, `UserKnownHostsFile`,
//! `StrictHostKeyChecking`), so agents such as 1Password's work the same as with `ssh`.
//! The server's host key must be in `known_hosts`.

use super::known_hosts::{self, HostKeyStatus};
use git2::transport::{Service, SmartSubtransport, SmartSubtransportStream};
use git2::{ErrorClass, ErrorCode};
use log::{debug, warn};
use percent_encoding::percent_decode_str;
use russh::client::{self, AuthResult, Handle, Msg};
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, Disconnect, Preferred};
use ssh2_config::{HostParams, ParseRule, SshConfig, StrictHostKeyChecking};
use std::borrow::Cow;
use std::env;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::runtime::Runtime;

const DEFAULT_PORT: u16 = 22;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const SSH_AUTH_SOCK: &str = "SSH_AUTH_SOCK";
const DEFAULT_IDENTITY_FILES: [&str; 3] = ["~/.ssh/id_ed25519", "~/.ssh/id_ecdsa", "~/.ssh/id_rsa"];
const URL_SCHEMES: [&str; 3] = ["ssh://", "ssh+git://", "git+ssh://"];
/// Extended data type of a channel's stderr (RFC 4254, section 5.2).
const STDERR: u32 = 1;

pub(super) struct SshSubtransport;

impl SmartSubtransport for SshSubtransport {
    fn action(
        &self,
        url: &str,
        action: Service,
    ) -> Result<Box<dyn SmartSubtransportStream>, git2::Error> {
        // libgit2 reuses the stream of the *Ls action for the action that follows it,
        // so only the *Ls actions open a connection.
        let program = match action {
            Service::UploadPackLs | Service::UploadPack => "git-upload-pack",
            Service::ReceivePackLs | Service::ReceivePack => "git-receive-pack",
        };

        let url = SshUrl::parse(url).map_err(|message| {
            git2::Error::new(ErrorCode::GenericError, ErrorClass::Ssh, message)
        })?;

        let stream = SshStream::connect(&url, program).map_err(SshError::into_git_error)?;
        Ok(Box::new(stream))
    }

    fn close(&self) -> Result<(), git2::Error> {
        Ok(())
    }
}

#[derive(Debug, Error)]
enum SshError {
    #[error(transparent)]
    Ssh(#[from] russh::Error),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("timed out connecting to {0}")]
    Timeout(String),
    #[error(
        "the host key of {host} is not in known_hosts ({fingerprint}); \
         verify it and add it, for example by running `ssh -T {user}@{host}` once"
    )]
    UnknownHostKey {
        host: String,
        user: String,
        fingerprint: String,
    },
    #[error(
        "the host key of {host} does not match the one recorded in {path}:{line} ({fingerprint}); \
         someone may be intercepting the connection, or the host key was changed"
    )]
    ChangedHostKey {
        host: String,
        fingerprint: String,
        path: String,
        line: usize,
    },
    #[error("the host key of {host} is revoked in {path}:{line} ({fingerprint})")]
    RevokedHostKey {
        host: String,
        fingerprint: String,
        path: String,
        line: usize,
    },
    #[error("SSH authentication as {user}@{host} failed: {details}")]
    Authentication {
        user: String,
        host: String,
        details: String,
    },
}

impl SshError {
    fn into_git_error(self) -> git2::Error {
        let code = match &self {
            Self::Authentication { .. } => ErrorCode::Auth,
            Self::UnknownHostKey { .. }
            | Self::ChangedHostKey { .. }
            | Self::RevokedHostKey { .. } => ErrorCode::Certificate,
            _ => ErrorCode::GenericError,
        };
        git2::Error::new(code, ErrorClass::Ssh, self.to_string())
    }
}

/// The parts of an SSH remote URL, either `ssh://[user@]host[:port]/path` or scp-like
/// `[user@]host:path`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SshUrl {
    user: Option<String>,
    host: String,
    port: Option<u16>,
    path: String,
}

impl SshUrl {
    fn parse(url: &str) -> Result<Self, String> {
        let invalid = || format!("invalid SSH URL: {url}");

        let scheme_rest = URL_SCHEMES.iter().find_map(|scheme| {
            url.get(..scheme.len())
                .filter(|prefix| prefix.eq_ignore_ascii_case(scheme))
                .map(|_| &url[scheme.len()..])
        });

        let parsed = match scheme_rest {
            Some(rest) => {
                let parsed = url::Url::parse(&format!("ssh://{rest}")).map_err(|_| invalid())?;
                let host = parsed
                    .host_str()
                    .filter(|host| !host.is_empty())
                    .ok_or_else(invalid)?
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                let path = decode(parsed.path());
                // ssh://host/~user/repo addresses a path relative to a home directory.
                let path = match path.strip_prefix("/~") {
                    Some(rest) => format!("~{rest}"),
                    None => path,
                };

                Self {
                    user: Some(decode(parsed.username())).filter(|user| !user.is_empty()),
                    host,
                    port: parsed.port(),
                    path,
                }
            }
            None => {
                let (user, rest) = match url.split_once('@') {
                    Some((user, rest)) if !user.contains([':', '/']) => (Some(user), rest),
                    _ => (None, url),
                };
                let (host, path) = match rest.strip_prefix('[') {
                    Some(bracketed) => bracketed.split_once("]:"),
                    None => rest.split_once(':'),
                }
                .ok_or_else(invalid)?;

                Self {
                    user: user.map(str::to_string),
                    host: host.to_string(),
                    port: None,
                    path: path.to_string(),
                }
            }
        };

        if parsed.host.is_empty() || parsed.path.is_empty() || parsed.path == "/" {
            return Err(invalid());
        }

        Ok(parsed)
    }
}

fn decode(value: &str) -> String {
    percent_decode_str(value).decode_utf8_lossy().into_owned()
}

/// Quotes an argument for the remote shell the way git does.
fn shell_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for c in value.chars() {
        match c {
            '\'' | '!' => {
                quoted.push_str("'\\");
                quoted.push(c);
                quoted.push('\'');
            }
            _ => quoted.push(c),
        }
    }
    quoted.push('\'');
    quoted
}

/// Where and how to connect, after applying `~/.ssh/config`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Destination {
    host: String,
    port: u16,
    user: String,
    identity_agent: Option<PathBuf>,
    identity_files: Vec<PathBuf>,
    identities_only: bool,
    known_hosts_files: Vec<PathBuf>,
    accept_unknown_host_keys: bool,
    connect_timeout: Duration,
}

/// The local environment that settings are resolved against.
struct LocalEnvironment {
    home: Option<PathBuf>,
    local_user: Option<String>,
    agent_socket: Option<String>,
}

impl LocalEnvironment {
    fn current() -> Self {
        Self {
            home: env::home_dir(),
            local_user: env::var("USER").or_else(|_| env::var("LOGNAME")).ok(),
            agent_socket: env::var(SSH_AUTH_SOCK).ok().filter(|v| !v.is_empty()),
        }
    }

    fn var(&self, name: &str) -> Option<String> {
        match name {
            SSH_AUTH_SOCK => self.agent_socket.clone(),
            _ => env::var(name).ok().filter(|v| !v.is_empty()),
        }
    }
}

impl Destination {
    fn resolve(url: &SshUrl) -> Self {
        let local = LocalEnvironment::current();
        let params = load_ssh_config(local.home.as_deref())
            .unwrap_or_default()
            .query(&url.host);

        Self::from_params(url, &params, &local)
    }

    fn from_params(url: &SshUrl, params: &HostParams, local: &LocalEnvironment) -> Self {
        let host = params
            .host_name
            .as_deref()
            .map(|name| name.replace("%h", &url.host))
            .unwrap_or_else(|| url.host.clone());
        let port = url.port.or(params.port).unwrap_or(DEFAULT_PORT);
        let user = url
            .user
            .clone()
            .or_else(|| params.user.clone())
            .or_else(|| local.local_user.clone())
            .unwrap_or_else(|| "git".to_string());

        if params.proxy_command.is_some() || params.proxy_jump.is_some() {
            warn!(
                "ProxyCommand and ProxyJump from ~/.ssh/config are not supported, connecting to {host} directly"
            );
        }

        let tokens = Tokens {
            home: local.home.as_deref(),
            host: &host,
            port,
            user: &user,
            local_user: local.local_user.as_deref(),
        };

        let identity_agent = match params.identity_agent.as_deref().map(unquote) {
            Some(value) if value.eq_ignore_ascii_case("none") => None,
            Some(SSH_AUTH_SOCK) | None => local.agent_socket.clone().map(PathBuf::from),
            Some(value) => match value.strip_prefix('$') {
                Some(variable) => local.var(variable).map(PathBuf::from),
                None => Some(tokens.expand_path(value)),
            },
        };

        let identity_files = match &params.identity_file {
            Some(files) if !files.is_empty() => files
                .iter()
                .map(|file| tokens.expand_path(unquote(&file.to_string_lossy())))
                .collect(),
            _ => DEFAULT_IDENTITY_FILES
                .iter()
                .map(|file| tokens.expand_path(file))
                .collect(),
        };

        let mut known_hosts_files = match &params.user_known_hosts_file {
            Some(files) if !files.is_empty() => files
                .iter()
                .map(|file| tokens.expand_path(unquote(file)))
                .collect(),
            _ => known_hosts::default_files(local.home.as_deref()),
        };
        if let Some(global) = &params.global_known_hosts_file {
            known_hosts_files.extend(global.iter().map(|file| tokens.expand_path(unquote(file))));
        }

        Self {
            host,
            port,
            user,
            identity_agent,
            identity_files,
            identities_only: params.identities_only.unwrap_or(false),
            known_hosts_files,
            accept_unknown_host_keys: matches!(
                params.strict_host_key_checking,
                Some(StrictHostKeyChecking::No | StrictHostKeyChecking::AcceptNew)
            ),
            connect_timeout: params.connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT),
        }
    }
}

fn load_ssh_config(home: Option<&Path>) -> Option<SshConfig> {
    let home = home?;
    let file = File::open(home.join(".ssh/config")).ok()?;

    SshConfig::default()
        .home_dir(home)
        .parse(&mut BufReader::new(file), ParseRule::ALLOW_UNKNOWN_FIELDS)
        .inspect_err(|err| warn!("Ignoring ~/.ssh/config, it could not be parsed: {err}"))
        .ok()
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value)
}

/// Values for the `%` tokens and `~` that `ssh_config` paths may contain.
struct Tokens<'a> {
    home: Option<&'a Path>,
    host: &'a str,
    port: u16,
    user: &'a str,
    local_user: Option<&'a str>,
}

impl Tokens<'_> {
    fn expand_path(&self, value: &str) -> PathBuf {
        let home = self.home.map(|home| home.to_string_lossy().into_owned());
        let mut expanded = String::with_capacity(value.len());
        let mut chars = value.chars();

        while let Some(c) = chars.next() {
            if c != '%' {
                expanded.push(c);
                continue;
            }
            match chars.next() {
                Some('%') => expanded.push('%'),
                Some('d') => expanded.push_str(home.as_deref().unwrap_or("~")),
                Some('h') => expanded.push_str(self.host),
                Some('p') => expanded.push_str(&self.port.to_string()),
                Some('r') => expanded.push_str(self.user),
                Some('u') => expanded.push_str(self.local_user.unwrap_or_default()),
                Some(other) => {
                    expanded.push('%');
                    expanded.push(other);
                }
                None => expanded.push('%'),
            }
        }

        match (expanded.strip_prefix('~'), &home) {
            (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with('/') => {
                PathBuf::from(format!("{home}{rest}"))
            }
            _ => PathBuf::from(expanded),
        }
    }
}

/// Verifies the server's host key while connecting.
struct HostKeyVerifier {
    destination: Destination,
}

impl client::Handler for HostKeyVerifier {
    type Error = SshError;

    async fn check_server_key(
        &mut self,
        server_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = match server_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(certificate) => {
                PublicKey::new(certificate.public_key().clone(), "")
            }
        };
        let destination = &self.destination;
        let host = destination.host.clone();
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();

        match known_hosts::check(
            &destination.known_hosts_files,
            &destination.host,
            destination.port,
            &key,
        ) {
            HostKeyStatus::Known => Ok(true),
            HostKeyStatus::Unknown if destination.accept_unknown_host_keys => {
                warn!(
                    "Accepting unknown host key of {host} ({fingerprint}) as ~/.ssh/config allows"
                );
                Ok(true)
            }
            HostKeyStatus::Unknown => Err(SshError::UnknownHostKey {
                host,
                user: destination.user.clone(),
                fingerprint,
            }),
            HostKeyStatus::Changed { path, line } => Err(SshError::ChangedHostKey {
                host,
                fingerprint,
                path: path.display().to_string(),
                line,
            }),
            HostKeyStatus::Revoked { path, line } => Err(SshError::RevokedHostKey {
                host,
                fingerprint,
                path: path.display().to_string(),
                line,
            }),
        }
    }
}

/// Host key algorithms with those already recorded for the host first, so the server
/// presents a key that `known_hosts` can verify.
fn preferred_host_key_algorithms(destination: &Destination) -> Preferred {
    let known = known_hosts::known_algorithms(
        &destination.known_hosts_files,
        &destination.host,
        destination.port,
    );
    let (mut algorithms, rest): (Vec<_>, Vec<_>) = Preferred::DEFAULT
        .key
        .iter()
        .cloned()
        .partition(|algorithm| {
            known
                .iter()
                .any(|known| known_hosts::same_key_type(known, algorithm))
        });
    algorithms.extend(rest);

    Preferred {
        key: Cow::Owned(algorithms),
        ..Preferred::DEFAULT
    }
}

type Session = Handle<HostKeyVerifier>;

async fn open_session(destination: &Destination) -> Result<Session, SshError> {
    let config = Arc::new(client::Config {
        preferred: preferred_host_key_algorithms(destination),
        nodelay: true,
        ..Default::default()
    });
    let verifier = HostKeyVerifier {
        destination: destination.clone(),
    };
    let address = (destination.host.as_str(), destination.port);

    let mut session = tokio::time::timeout(
        destination.connect_timeout,
        client::connect(config, address, verifier),
    )
    .await
    .map_err(|_| SshError::Timeout(format!("{}:{}", destination.host, destination.port)))??;

    authenticate(&mut session, destination).await?;
    Ok(session)
}

/// Public keys of the configured identity files, read from `<file>.pub` or the file itself.
fn identity_public_keys(files: &[PathBuf]) -> Vec<PublicKey> {
    files
        .iter()
        .filter_map(|file| {
            let mut public = file.clone().into_os_string();
            public.push(".pub");
            russh::keys::load_public_key(PathBuf::from(public))
                .or_else(|_| russh::keys::load_public_key(file))
                .ok()
        })
        .collect()
}

/// Agent keys to try: keys matching an identity file first, and only those with
/// `IdentitiesOnly`. Certificates are skipped.
fn agent_keys_to_try(
    identities: Vec<AgentIdentity>,
    preferred: &[PublicKey],
    identities_only: bool,
) -> Vec<PublicKey> {
    let (mut keys, others): (Vec<_>, Vec<_>) = identities
        .into_iter()
        .filter_map(|identity| match identity {
            AgentIdentity::PublicKey { key, .. } => Some(key),
            AgentIdentity::Certificate { .. } => None,
        })
        .partition(|key| {
            preferred
                .iter()
                .any(|wanted| wanted.key_data() == key.key_data())
        });

    if !identities_only {
        keys.extend(others);
    }
    keys
}

/// What authentication tried, for the error message if nothing worked.
#[derive(Default)]
struct Notes(Vec<String>);

impl Notes {
    fn add(&mut self, note: String) {
        debug!("SSH authentication: {note}");
        self.0.push(note);
    }
}

async fn authenticate(session: &mut Session, destination: &Destination) -> Result<(), SshError> {
    let user = destination.user.as_str();
    let preferred = identity_public_keys(&destination.identity_files);
    let mut rsa_hash: Option<Option<HashAlg>> = None;
    let mut tried: Vec<PublicKey> = Vec::new();
    let mut notes = Notes::default();

    match &destination.identity_agent {
        Some(socket) => match AgentClient::connect_uds(socket).await {
            Ok(mut agent) => match agent.request_identities().await {
                Ok(identities) => {
                    let keys =
                        agent_keys_to_try(identities, &preferred, destination.identities_only);
                    notes.add(format!(
                        "{} key(s) from the agent at {}",
                        keys.len(),
                        socket.display()
                    ));

                    for key in keys {
                        let hash = rsa_hash_for(session, &key, &mut rsa_hash).await?;
                        let fingerprint = key.fingerprint(HashAlg::Sha256);
                        debug!(
                            "Trying agent key {fingerprint} for {user}@{}",
                            destination.host
                        );

                        match session
                            .authenticate_publickey_with(user, key.clone(), hash, &mut agent)
                            .await
                        {
                            Ok(AuthResult::Success) => return Ok(()),
                            Ok(AuthResult::Failure { .. }) => {}
                            Err(err) => debug!("The agent did not sign with {fingerprint}: {err}"),
                        }
                        tried.push(key);
                    }
                }
                Err(err) => notes.add(format!(
                    "could not list keys of the agent at {}: {err}",
                    socket.display()
                )),
            },
            Err(err) => notes.add(format!(
                "could not connect to the agent at {}: {err}",
                socket.display()
            )),
        },
        None => notes.add("no SSH agent is configured".to_string()),
    }

    let mut files_tried = 0;
    for file in &destination.identity_files {
        let key = match russh::keys::load_secret_key(file, None) {
            Ok(key) => key,
            Err(russh::keys::Error::KeyIsEncrypted) => {
                notes.add(format!(
                    "{} is passphrase-protected, add it to your SSH agent to use it",
                    file.display()
                ));
                continue;
            }
            Err(err) => {
                debug!("Not using {} as an identity: {err}", file.display());
                continue;
            }
        };

        let public = key.public_key().clone();
        if tried.iter().any(|t| t.key_data() == public.key_data()) {
            continue;
        }

        let hash = rsa_hash_for(session, &public, &mut rsa_hash).await?;
        files_tried += 1;
        debug!("Trying identity file {}", file.display());

        let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
        if let AuthResult::Success = session.authenticate_publickey(user, key).await? {
            return Ok(());
        }
    }
    notes.add(format!("{files_tried} identity file(s)"));

    Err(SshError::Authentication {
        user: user.to_string(),
        host: destination.host.clone(),
        details: format!("the server accepted none of: {}", notes.0.join(", ")),
    })
}

/// The signature hash for RSA keys, asked of the server once.
async fn rsa_hash_for(
    session: &Session,
    key: &PublicKey,
    cache: &mut Option<Option<HashAlg>>,
) -> Result<Option<HashAlg>, SshError> {
    if !key.algorithm().is_rsa() {
        return Ok(None);
    }
    if cache.is_none() {
        *cache = Some(session.best_supported_rsa_hash().await?.flatten());
    }
    Ok(cache.flatten())
}

/// A remote `git-upload-pack` or `git-receive-pack` over an SSH channel.
///
/// libgit2 drives it from a blocking thread, so it runs its own small runtime.
struct SshStream {
    session: Session,
    channel: Channel<Msg>,
    pending: bytes::Bytes,
    stderr: Vec<u8>,
    exit_status: Option<u32>,
    received_data: bool,
    closed: bool,
    // Dropped last: the session and channel belong to it.
    runtime: Runtime,
}

impl SshStream {
    fn connect(url: &SshUrl, program: &str) -> Result<Self, SshError> {
        let destination = Destination::resolve(url);
        debug!(
            "Connecting to {}@{}:{} for {program}",
            destination.user, destination.host, destination.port
        );

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("af-ssh")
            .enable_all()
            .build()?;

        let command = format!("{program} {}", shell_quote(&url.path));
        let (session, channel) = runtime.block_on(async {
            let session = open_session(&destination).await?;
            let channel = session.channel_open_session().await?;
            channel.exec(true, command).await?;
            Ok::<_, SshError>((session, channel))
        })?;

        Ok(Self {
            session,
            channel,
            pending: bytes::Bytes::new(),
            stderr: Vec::new(),
            exit_status: None,
            received_data: false,
            closed: false,
            runtime,
        })
    }

    /// End of stream: an error carrying the remote's stderr if the command failed.
    fn finish(&self) -> io::Result<usize> {
        let stderr = String::from_utf8_lossy(&self.stderr).trim().to_string();
        let failed = self.exit_status.is_some_and(|status| status != 0) || !self.received_data;

        match (failed, stderr.is_empty(), self.exit_status) {
            (true, false, _) => Err(io::Error::other(stderr)),
            (true, true, Some(status)) if status != 0 => Err(io::Error::other(format!(
                "the remote command exited with status {status}"
            ))),
            _ => {
                if !stderr.is_empty() {
                    debug!("Remote stderr: {stderr}");
                }
                Ok(0)
            }
        }
    }
}

impl Read for SshStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pending.is_empty() {
            if self.closed {
                return self.finish();
            }

            match self.runtime.block_on(self.channel.wait()) {
                Some(ChannelMsg::Data { data }) => {
                    self.received_data = true;
                    self.pending = data;
                }
                Some(ChannelMsg::ExtendedData { data, ext: STDERR }) => {
                    self.stderr.extend_from_slice(&data);
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    self.exit_status = Some(exit_status);
                }
                Some(ChannelMsg::Failure) => {
                    return Err(io::Error::other(
                        "the server refused to run the git command",
                    ));
                }
                Some(ChannelMsg::Close) | None => self.closed = true,
                Some(_) => {}
            }
        }

        let n = buf.len().min(self.pending.len());
        buf[..n].copy_from_slice(&self.pending.split_to(n));
        Ok(n)
    }
}

impl Write for SshStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.runtime
            .block_on(self.channel.data(buf))
            .map_err(io::Error::other)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for SshStream {
    fn drop(&mut self) {
        self.runtime.block_on(async {
            let _ = self.channel.close().await;
            let _ = self
                .session
                .disconnect(Disconnect::ByApplication, "", "en")
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh2_config::DefaultAlgorithms;

    fn url(user: Option<&str>, host: &str, port: Option<u16>, path: &str) -> SshUrl {
        SshUrl {
            user: user.map(str::to_string),
            host: host.to_string(),
            port,
            path: path.to_string(),
        }
    }

    #[test]
    fn parses_scp_like_urls() {
        assert_eq!(
            SshUrl::parse("git@github.com:org/repo.git").unwrap(),
            url(Some("git"), "github.com", None, "org/repo.git")
        );
        assert_eq!(
            SshUrl::parse("github.com:org/repo.git").unwrap(),
            url(None, "github.com", None, "org/repo.git")
        );
        assert_eq!(
            SshUrl::parse("git@[::1]:org/repo.git").unwrap(),
            url(Some("git"), "::1", None, "org/repo.git")
        );
    }

    #[test]
    fn parses_ssh_scheme_urls() {
        assert_eq!(
            SshUrl::parse("ssh://git@github.com/org/repo.git").unwrap(),
            url(Some("git"), "github.com", None, "/org/repo.git")
        );
        assert_eq!(
            SshUrl::parse("SSH://git@example.com:2222/org/my%20repo.git").unwrap(),
            url(Some("git"), "example.com", Some(2222), "/org/my repo.git")
        );
        assert_eq!(
            SshUrl::parse("git+ssh://example.com/~alice/repo.git").unwrap(),
            url(None, "example.com", None, "~alice/repo.git")
        );
        assert_eq!(
            SshUrl::parse("ssh://git@[::1]:2222/repo.git").unwrap(),
            url(Some("git"), "::1", Some(2222), "/repo.git")
        );
    }

    #[test]
    fn rejects_urls_without_host_or_path() {
        assert!(SshUrl::parse("ssh://github.com").is_err());
        assert!(SshUrl::parse("ssh://github.com/").is_err());
        assert!(SshUrl::parse("github.com").is_err());
        assert!(SshUrl::parse(":org/repo.git").is_err());
    }

    #[test]
    fn quotes_paths_like_git() {
        assert_eq!(shell_quote("org/repo.git"), "'org/repo.git'");
        assert_eq!(shell_quote("it's!"), "'it'\\''s'\\!''");
    }

    fn local() -> LocalEnvironment {
        LocalEnvironment {
            home: Some(PathBuf::from("/home/alice")),
            local_user: Some("alice".to_string()),
            agent_socket: Some("/tmp/agent.sock".to_string()),
        }
    }

    fn params(config: &str, host: &str) -> HostParams {
        SshConfig::default()
            .home_dir("/home/alice")
            .parse(&mut config.as_bytes(), ParseRule::ALLOW_UNKNOWN_FIELDS)
            .unwrap()
            .query(host)
    }

    #[test]
    fn defaults_without_ssh_config() {
        let destination = Destination::from_params(
            &url(Some("git"), "github.com", None, "org/repo.git"),
            &HostParams::new(&DefaultAlgorithms::empty()),
            &local(),
        );

        assert_eq!(destination.host, "github.com");
        assert_eq!(destination.port, 22);
        assert_eq!(destination.user, "git");
        assert_eq!(
            destination.identity_agent,
            Some(PathBuf::from("/tmp/agent.sock"))
        );
        assert_eq!(
            destination.identity_files,
            vec![
                PathBuf::from("/home/alice/.ssh/id_ed25519"),
                PathBuf::from("/home/alice/.ssh/id_ecdsa"),
                PathBuf::from("/home/alice/.ssh/id_rsa"),
            ]
        );
        assert_eq!(
            destination.known_hosts_files[0],
            PathBuf::from("/home/alice/.ssh/known_hosts")
        );
        assert!(!destination.identities_only);
        assert!(!destination.accept_unknown_host_keys);
    }

    #[test]
    fn applies_ssh_config() {
        let config = r#"
Host gh
  HostName github.com
  Port 2222
  User someone
  IdentityFile ~/.ssh/%h_key
  IdentitiesOnly yes
  StrictHostKeyChecking accept-new

Host *
  IdentityAgent "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
  UserKnownHostsFile ~/.ssh/known_hosts_%r
"#;
        let destination = Destination::from_params(
            &url(None, "gh", None, "org/repo.git"),
            &params(config, "gh"),
            &local(),
        );

        assert_eq!(destination.host, "github.com");
        assert_eq!(destination.port, 2222);
        assert_eq!(destination.user, "someone");
        assert_eq!(
            destination.identity_agent,
            Some(PathBuf::from(
                "/home/alice/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
            ))
        );
        assert_eq!(
            destination.identity_files,
            vec![PathBuf::from("/home/alice/.ssh/github.com_key")]
        );
        assert_eq!(
            destination.known_hosts_files,
            vec![PathBuf::from("/home/alice/.ssh/known_hosts_someone")]
        );
        assert!(destination.identities_only);
        assert!(destination.accept_unknown_host_keys);
    }

    #[test]
    fn url_user_and_port_override_ssh_config() {
        let destination = Destination::from_params(
            &url(Some("git"), "gh", Some(22), "org/repo.git"),
            &params("Host gh\n  User someone\n  Port 2222\n", "gh"),
            &local(),
        );

        assert_eq!(destination.user, "git");
        assert_eq!(destination.port, 22);
    }

    #[test]
    fn identity_agent_values() {
        let agent = |value: &str| {
            Destination::from_params(
                &url(Some("git"), "github.com", None, "org/repo.git"),
                &params(&format!("Host *\n  IdentityAgent {value}\n"), "github.com"),
                &local(),
            )
            .identity_agent
        };

        assert_eq!(agent("none"), None);
        assert_eq!(
            agent("SSH_AUTH_SOCK"),
            Some(PathBuf::from("/tmp/agent.sock"))
        );
        assert_eq!(
            agent("$SSH_AUTH_SOCK"),
            Some(PathBuf::from("/tmp/agent.sock"))
        );
        assert_eq!(agent("/run/agent"), Some(PathBuf::from("/run/agent")));
    }

    #[test]
    fn prefers_agent_keys_matching_identity_files() {
        let a = PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
        )
        .unwrap();
        let b = PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGvXkKp1eE1aYQ8V+Jm7DBVb2NwqJZ0Q2eO6lYV0q0ZK",
        )
        .unwrap();
        let identities = || {
            vec![
                AgentIdentity::from(a.clone()),
                AgentIdentity::from(b.clone()),
            ]
        };

        assert_eq!(
            agent_keys_to_try(identities(), std::slice::from_ref(&b), false),
            vec![b.clone(), a.clone()]
        );
        assert_eq!(
            agent_keys_to_try(identities(), std::slice::from_ref(&b), true),
            vec![b.clone()]
        );
        assert_eq!(agent_keys_to_try(identities(), &[], false), vec![a, b]);
    }
}
