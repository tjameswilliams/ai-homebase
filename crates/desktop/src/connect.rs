//! Finding the gateway to show.

use std::path::PathBuf;

use homebase_client::{Endpoint, locate};

/// What the command line said about where the gateway is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Asked {
    pub socket: Option<PathBuf>,
    pub url: Option<String>,
}

/// Where to reach the gateway: the address given (with the client key in
/// `HOMEBASE_TOKEN`), else the socket given, else the socket of a gateway
/// on this machine.
///
/// Unlike the `homebase` command this reads no config file, so a gateway
/// whose socket is somewhere unusual has to be named.
pub fn endpoint(asked: &Asked, env: locate::Env<'_>) -> Result<Endpoint, String> {
    if let Some(url) = asked.url.as_ref().or(env("HOMEBASE_URL").as_ref()) {
        return Ok(Endpoint::Http {
            base: url.clone(),
            token: env("HOMEBASE_TOKEN").filter(|token| !token.is_empty()),
        });
    }
    if let Some(socket) = &asked.socket {
        return Ok(Endpoint::Unix(socket.clone()));
    }
    locate::socket(env).map(Endpoint::Unix).ok_or_else(|| {
        "no gateway was found on this machine; name one with --socket <path>, or with --url <address> and its client key in HOMEBASE_TOKEN".to_owned()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    #[test]
    fn an_address_wins_over_a_socket_and_takes_the_key_from_the_environment() {
        let pairs = [
            ("HOMEBASE_TOKEN", "hb_test"),
            ("HOMEBASE_SOCKET", "/tmp/s.sock"),
        ];
        let asked = Asked {
            socket: Some("/tmp/other.sock".into()),
            url: Some("https://gateway.example.ts.net:8787".into()),
        };
        match endpoint(&asked, &env(&pairs)).unwrap() {
            Endpoint::Http { base, token } => {
                assert_eq!(base, "https://gateway.example.ts.net:8787");
                assert_eq!(token.as_deref(), Some("hb_test"));
            }
            other => panic!("expected an address, got {other}"),
        }
        // The address may come from the environment too.
        let pairs = [("HOMEBASE_URL", "http://127.0.0.1:8787")];
        assert!(matches!(
            endpoint(&Asked::default(), &env(&pairs)).unwrap(),
            Endpoint::Http { token: None, .. }
        ));
    }

    #[test]
    fn a_socket_is_the_one_named_or_the_one_found() {
        let asked = Asked {
            socket: Some("/tmp/named.sock".into()),
            url: None,
        };
        assert!(matches!(
            endpoint(&asked, &env(&[])).unwrap(),
            Endpoint::Unix(path) if path.as_os_str() == "/tmp/named.sock"
        ));
        let pairs = [("HOMEBASE_SOCKET", "/tmp/env.sock")];
        assert!(matches!(
            endpoint(&Asked::default(), &env(&pairs)).unwrap(),
            Endpoint::Unix(path) if path.as_os_str() == "/tmp/env.sock"
        ));
    }
}
