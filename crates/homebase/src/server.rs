//! The listeners: TCP for inference and the key-protected admin API, and a
//! unix socket for local administration.

use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::get;
use axum::serve::ListenerExt;
use axum::{Extension, Router};
use http::StatusCode;
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::watch;

use crate::admin::{self, LocalSocket};
use crate::discover;
use crate::gateway::Gateway;
use crate::mcp;
use crate::pages;
use crate::proxy::{self, gateway_error};
use crate::remote;

/// How long in-flight streams may keep running after shutdown is requested.
const DRAIN: Duration = Duration::from_secs(120);

/// Funnel traffic comes from the public internet with no identity.
async fn refuse_funnel(req: Request, next: Next) -> Response {
    if req.headers().contains_key("tailscale-funnel-request") {
        return gateway_error(
            StatusCode::FORBIDDEN,
            "funnel_refused",
            "this gateway does not accept requests through Tailscale Funnel",
        );
    }
    next.run(req).await
}

async fn healthz() -> &'static str {
    "ok\n"
}

/// The MCP server, behind the same check of who is calling as the admin API.
fn mcp_routes(gateway: Arc<Gateway>) -> Router<Arc<Gateway>> {
    Router::new()
        .route_service(mcp::PATH, mcp::service(gateway.clone()))
        .layer(axum::middleware::from_fn_with_state(
            gateway,
            admin::identify,
        ))
}

/// The router for the TCP listener: everything except the gateway's own few
/// routes falls through to the proxy.
pub fn tcp_router(gateway: Arc<Gateway>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .nest("/api/v1", admin::router(gateway.clone()))
        .merge(mcp_routes(gateway.clone()))
        .merge(pages::router())
        .merge(discover::router())
        .fallback(proxy::handle)
        .layer(axum::middleware::from_fn(refuse_funnel))
        // Outermost, so that it sees every request and every answer.
        .layer(axum::middleware::from_fn_with_state(
            gateway.clone(),
            remote::observe,
        ))
        .with_state(gateway)
}

/// The router for the admin socket: the admin API and the MCP server only,
/// with every caller treated as an administrator. It must never be exposed to a network.
pub fn socket_router(gateway: Arc<Gateway>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .nest("/api/v1", admin::router(gateway.clone()))
        .merge(mcp_routes(gateway.clone()))
        .fallback(|| async {
            gateway_error(
                StatusCode::NOT_FOUND,
                "not_found",
                "the admin socket serves only /api/v1 and /mcp",
            )
        })
        .layer(axum::middleware::from_fn(refuse_funnel))
        .layer(Extension(LocalSocket))
        .with_state(gateway)
}

/// Bind the admin socket, replacing a stale one left by a previous run but
/// refusing to take over from a daemon that is still answering.
pub fn bind_admin_socket(path: &Path) -> Result<UnixListener> {
    if path.exists() {
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            bail!(
                "another homebase is already serving the admin socket {}",
                path.display()
            );
        }
        std::fs::remove_file(path)
            .with_context(|| format!("removing the stale socket {}", path.display()))?;
    }
    let listener = UnixListener::bind(path)
        .with_context(|| format!("binding the admin socket {}", path.display()))?;
    // Owner and group only. The directory above it narrows this further.
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
            .with_context(|| format!("setting permissions on {}", path.display()))?;
    }
    Ok(listener)
}

/// Serve until `shutdown` resolves, then stop accepting connections and let
/// in-flight streams finish, for at most two minutes.
pub async fn serve(
    listener: TcpListener,
    admin_socket: Option<UnixListener>,
    gateway: Arc<Gateway>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let (stop_tx, stop_rx) = watch::channel(false);
    let stopped = |mut rx: watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|stop| *stop).await;
    };

    // Small SSE events must leave immediately, not wait on Nagle's algorithm.
    let listener = listener.tap_io(|tcp| {
        let _ = tcp.set_nodelay(true);
    });
    let tcp = tokio::spawn(
        axum::serve(
            listener,
            // With the address of the other end of each connection.
            tcp_router(gateway.clone()).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(stopped(stop_rx.clone()))
        .into_future(),
    );
    let socket = admin_socket.map(|socket| {
        tokio::spawn(
            axum::serve(socket, socket_router(gateway.clone()))
                .with_graceful_shutdown(stopped(stop_rx.clone()))
                .into_future(),
        )
    });

    // Writes the request log and keeps balances fresh; ends with the daemon.
    let background = tokio::spawn(gateway.clone().run_background());

    let closer = gateway.clone();
    tokio::spawn(async move {
        shutdown.await;
        closer.begin_shutdown();
        let _ = stop_tx.send(true);
    });

    let serving = async {
        tcp.await.context("the HTTP server task failed")??;
        if let Some(socket) = socket {
            socket.await.context("the admin socket task failed")??;
        }
        anyhow::Ok(())
    };
    let deadline = async {
        stopped(stop_rx.clone()).await;
        tokio::time::sleep(DRAIN).await;
    };
    let outcome = tokio::select! {
        result = serving => result.context("serving HTTP"),
        _ = deadline => {
            tracing::warn!("streams were still open {DRAIN:?} after shutdown was requested; exiting anyway");
            Ok(())
        }
    };
    // The background task stops when shutdown begins. Requests that ended
    // after that are written here.
    let _ = tokio::time::timeout(Duration::from_secs(5), background).await;
    gateway.flush_requests();
    outcome
}
