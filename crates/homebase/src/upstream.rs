//! HTTP clients for talking to providers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use axum::body::Body;
use hyper_rustls::{ConfigBuilderExt, HttpsConnector};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

pub type UpstreamClient = Client<HttpsConnector<HttpConnector>, Body>;

#[derive(Clone)]
pub struct ClientPair {
    /// Negotiates HTTP/2 where the upstream offers it.
    pub main: UpstreamClient,
    /// HTTP/1.1 only, for protocol upgrades (WebSocket).
    pub h1: UpstreamClient,
}

/// Builds upstream clients and keeps them across registry reloads, so a
/// change to one provider does not drop every provider's open connections.
/// Providers with the same connect timeout share a connection pool.
pub struct Upstreams {
    tls: rustls::ClientConfig,
    cache: Mutex<HashMap<Duration, ClientPair>>,
}

impl Upstreams {
    pub fn new() -> Result<Self> {
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .context("configuring TLS")?
        .with_native_roots()
        .context("loading the system's trusted certificates")?
        .with_no_client_auth();
        Ok(Self {
            tls,
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn clients(&self, connect_timeout: Duration) -> ClientPair {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(connect_timeout)
            .or_insert_with(|| ClientPair {
                main: self.build(connect_timeout, true),
                h1: self.build(connect_timeout, false),
            })
            .clone()
    }

    fn build(&self, connect_timeout: Duration, http2: bool) -> UpstreamClient {
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_nodelay(true);
        http.set_connect_timeout(Some(connect_timeout));

        let builder = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(self.tls.clone())
            .https_or_http()
            .enable_http1();
        let connector = if http2 {
            builder.enable_http2().wrap_connector(http)
        } else {
            builder.wrap_connector(http)
        };
        Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .build(connector)
    }
}
