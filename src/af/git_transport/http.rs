//! Smart HTTP(S) transport for libgit2, built on ureq and rustls.
//!
//! Certificates are checked by the operating system's verifier. Credentials come from the
//! URL or, when the server asks for them, from the credential helper in the git config
//! (as `git` itself does).

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use git2::transport::{Service, SmartSubtransport, SmartSubtransportStream};
use git2::{ErrorClass, ErrorCode};
use log::debug;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex, PoisonError};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::{Agent, ResponseExt};

const USER_AGENT: &str = concat!("git/2.0 (af/", env!("CARGO_PKG_VERSION"), ")");
const INFO_REFS: &str = "/info/refs";

pub(super) struct HttpSubtransport {
    agent: Agent,
    state: Arc<Mutex<State>>,
}

/// What the first request of a connection learned, for the ones that follow.
#[derive(Default)]
struct State {
    /// The repository URL after redirects, without credentials.
    base_url: Option<String>,
    authorization: Option<String>,
}

impl HttpSubtransport {
    pub(super) fn new() -> Self {
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .build();

        let agent = Agent::config_builder()
            .tls_config(tls)
            .user_agent(USER_AGENT)
            .http_status_as_error(false)
            .build()
            .into();

        Self {
            agent,
            state: Arc::default(),
        }
    }

    fn advertisement(&self, url: &str, service: &str) -> Result<HttpStream, git2::Error> {
        let (base_url, embedded_auth) = split_credentials(url)?;
        let request_url = format!("{base_url}{INFO_REFS}?service={service}");

        let mut authorization = embedded_auth;
        let mut response = self.get(&request_url, authorization.as_deref())?;

        if response.status() == 401 && authorization.is_none() {
            authorization = credential_helper(url);
            if authorization.is_some() {
                response = self.get(&request_url, authorization.as_deref())?;
            }
        }

        check_status(response.status().as_u16(), &base_url)?;

        let expected = format!("application/x-{service}-advertisement");
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if !content_type.starts_with(&expected) {
            return Err(http_error(
                ErrorCode::GenericError,
                format!("{base_url} is not a smart HTTP git server (got {content_type:?})"),
            ));
        }

        // Follow the repository if the server redirected the request.
        let final_url = response.get_uri().to_string();
        let base_url = final_url
            .split_once('?')
            .map_or(final_url.as_str(), |(path, _)| path)
            .strip_suffix(INFO_REFS)
            .map(str::to_string)
            .unwrap_or(base_url);

        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.base_url = Some(base_url);
        state.authorization = authorization;

        Ok(HttpStream::Response(Box::new(
            response.into_body().into_reader(),
        )))
    }

    fn rpc(&self, url: &str, service: &str) -> Result<HttpStream, git2::Error> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let base_url = match &state.base_url {
            Some(base_url) => base_url.clone(),
            None => split_credentials(url)?.0,
        };

        Ok(HttpStream::Request {
            agent: self.agent.clone(),
            url: format!("{base_url}/{service}"),
            service: service.to_string(),
            authorization: state.authorization.clone(),
            body: Vec::new(),
        })
    }

    fn get(
        &self,
        url: &str,
        authorization: Option<&str>,
    ) -> Result<ureq::http::Response<ureq::Body>, git2::Error> {
        debug!("GET {url}");
        let mut request = self.agent.get(url);
        if let Some(authorization) = authorization {
            request = request.header("Authorization", authorization);
        }
        request.call().map_err(request_error)
    }
}

impl SmartSubtransport for HttpSubtransport {
    fn action(
        &self,
        url: &str,
        action: Service,
    ) -> Result<Box<dyn SmartSubtransportStream>, git2::Error> {
        let stream = match action {
            Service::UploadPackLs => self.advertisement(url, "git-upload-pack")?,
            Service::ReceivePackLs => self.advertisement(url, "git-receive-pack")?,
            Service::UploadPack => self.rpc(url, "git-upload-pack")?,
            Service::ReceivePack => self.rpc(url, "git-receive-pack")?,
        };
        Ok(Box::new(stream))
    }

    fn close(&self) -> Result<(), git2::Error> {
        Ok(())
    }
}

enum HttpStream {
    /// A response being read.
    Response(Box<dyn Read + Send>),
    /// A request whose body libgit2 is still writing; sent on the first read.
    Request {
        agent: Agent,
        url: String,
        service: String,
        authorization: Option<String>,
        body: Vec<u8>,
    },
}

impl HttpStream {
    fn send(&mut self) -> io::Result<()> {
        let HttpStream::Request {
            agent,
            url,
            service,
            authorization,
            body,
        } = self
        else {
            return Ok(());
        };

        debug!("POST {url}");
        let mut request = agent
            .post(url.as_str())
            .header("Content-Type", format!("application/x-{service}-request"))
            .header("Accept", format!("application/x-{service}-result"));
        if let Some(authorization) = authorization {
            request = request.header("Authorization", authorization.as_str());
        }

        let response = request.send(&body[..]).map_err(io::Error::other)?;
        check_status(response.status().as_u16(), url)
            .map_err(|err| io::Error::other(err.message().to_string()))?;

        *self = HttpStream::Response(Box::new(response.into_body().into_reader()));
        Ok(())
    }
}

impl Read for HttpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.send()?;
        match self {
            HttpStream::Response(reader) => reader.read(buf),
            HttpStream::Request { .. } => unreachable!("the request was just sent"),
        }
    }
}

impl Write for HttpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            HttpStream::Request { body, .. } => {
                body.extend_from_slice(buf);
                Ok(buf.len())
            }
            HttpStream::Response(_) => Err(io::Error::other(
                "cannot write to an HTTP response that is being read",
            )),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Splits `user:password@` out of a URL: the URL without it, and a Basic authorization
/// header when both parts are present.
fn split_credentials(url: &str) -> Result<(String, Option<String>), git2::Error> {
    let mut parsed = url::Url::parse(url)
        .map_err(|err| http_error(ErrorCode::GenericError, format!("invalid URL {url}: {err}")))?;

    let authorization = match (parsed.username(), parsed.password()) {
        ("", _) | (_, None) => None,
        (user, Some(password)) => {
            let decode = |value: &str| {
                percent_encoding::percent_decode_str(value)
                    .decode_utf8_lossy()
                    .into_owned()
            };
            Some(basic_authorization(&decode(user), &decode(password)))
        }
    };

    // Keep the user name: it does not authenticate anything by itself.
    let _ = parsed.set_password(None);
    if authorization.is_some() {
        let _ = parsed.set_username("");
    }

    Ok((
        parsed.as_str().trim_end_matches('/').to_string(),
        authorization,
    ))
}

fn basic_authorization(user: &str, password: &str) -> String {
    format!("Basic {}", BASE64.encode(format!("{user}:{password}")))
}

/// Asks the git credential helper for the URL, as `git` does after a 401.
fn credential_helper(url: &str) -> Option<String> {
    let config = git2::Config::open_default().ok()?;
    let user = url::Url::parse(url)
        .ok()
        .map(|parsed| parsed.username().to_string())
        .filter(|user| !user.is_empty());

    let (user, password) = git2::CredentialHelper::new(url)
        .config(&config)
        .username(user.as_deref())
        .execute()?;

    Some(basic_authorization(&user, &password))
}

fn check_status(status: u16, url: &str) -> Result<(), git2::Error> {
    match status {
        200 => Ok(()),
        401 => Err(http_error(
            ErrorCode::Auth,
            format!("authentication required for {url}; no valid credentials were found"),
        )),
        403 => Err(http_error(
            ErrorCode::Auth,
            format!("access to {url} was denied"),
        )),
        404 => Err(http_error(
            ErrorCode::NotFound,
            format!("repository not found: {url}"),
        )),
        status => Err(http_error(
            ErrorCode::GenericError,
            format!("unexpected HTTP status {status} from {url}"),
        )),
    }
}

fn request_error(err: ureq::Error) -> git2::Error {
    http_error(ErrorCode::GenericError, err.to_string())
}

fn http_error(code: ErrorCode, message: String) -> git2::Error {
    git2::Error::new(code, ErrorClass::Http, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_urls_without_credentials() {
        assert_eq!(
            split_credentials("https://github.com/org/repo.git/").unwrap(),
            ("https://github.com/org/repo.git".to_string(), None)
        );
    }

    #[test]
    fn keeps_a_user_name_without_password() {
        assert_eq!(
            split_credentials("https://oauth2@gitlab.com/org/repo.git").unwrap(),
            ("https://oauth2@gitlab.com/org/repo.git".to_string(), None)
        );
    }

    #[test]
    fn moves_embedded_credentials_to_a_header() {
        assert_eq!(
            split_credentials("https://user:p%40ss@github.com/org/repo.git").unwrap(),
            (
                "https://github.com/org/repo.git".to_string(),
                Some(basic_authorization("user", "p@ss"))
            )
        );
        assert_eq!(basic_authorization("user", "p@ss"), "Basic dXNlcjpwQHNz");
    }

    #[test]
    fn maps_statuses_to_errors() {
        assert!(check_status(200, "u").is_ok());
        assert_eq!(check_status(401, "u").unwrap_err().code(), ErrorCode::Auth);
        assert_eq!(check_status(403, "u").unwrap_err().code(), ErrorCode::Auth);
        assert_eq!(
            check_status(404, "u").unwrap_err().code(),
            ErrorCode::NotFound
        );
        assert_eq!(
            check_status(500, "u").unwrap_err().code(),
            ErrorCode::GenericError
        );
    }

    #[test]
    fn buffers_the_request_body_until_read() {
        let mut stream = HttpStream::Request {
            agent: Agent::new_with_defaults(),
            url: "http://127.0.0.1:9/git-upload-pack".to_string(),
            service: "git-upload-pack".to_string(),
            authorization: None,
            body: Vec::new(),
        };

        stream.write_all(b"0032want ").unwrap();
        stream.write_all(b"abc\n").unwrap();

        let HttpStream::Request { body, .. } = &stream else {
            panic!("the request was sent before reading");
        };
        assert_eq!(body, b"0032want abc\n");
    }
}
