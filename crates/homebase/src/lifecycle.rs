//! Talking to the service manager. Everything here does nothing unless
//! systemd asked for it through the environment, so the same calls are made
//! unconditionally on every platform.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Send one `sd_notify` message. Returns false when no service manager is
/// listening.
pub fn notify(state: &str) -> bool {
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return false;
    };
    let Some(socket) = socket.to_str() else {
        return false;
    };
    match send(socket, state.as_bytes()) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(error = %e, "could not notify the service manager");
            false
        }
    }
}

#[cfg(target_os = "linux")]
fn send(socket: &str, message: &[u8]) -> io::Result<()> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr as UnixAddr, UnixDatagram};

    let datagram = UnixDatagram::unbound()?;
    match socket.strip_prefix('@') {
        // A leading '@' names a socket in the abstract namespace.
        Some(name) => {
            let addr = UnixAddr::from_abstract_name(name.as_bytes())?;
            datagram.send_to_addr(message, &addr)?;
        }
        None => {
            datagram.send_to(message, socket)?;
        }
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn send(socket: &str, message: &[u8]) -> io::Result<()> {
    std::os::unix::net::UnixDatagram::unbound()?.send_to(message, socket)?;
    Ok(())
}

#[cfg(not(unix))]
fn send(_socket: &str, _message: &[u8]) -> io::Result<()> {
    Ok(())
}

/// Tell the service manager the daemon is ready, and start answering its
/// watchdog if it set one (`WatchdogSec=`).
pub fn ready(listen: SocketAddr) {
    if !notify("READY=1") {
        return;
    }
    let Some(interval) = std::env::var("WATCHDOG_USEC")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|usec| *usec > 0)
        .map(Duration::from_micros)
    else {
        return;
    };
    // Ping at half the interval, and only after the listener has answered a
    // real request: a hung runtime or a dead accept loop stops the pings.
    let period = interval / 2;
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(period).await;
            match tokio::time::timeout(period, probe(listen)).await {
                Ok(Ok(())) => {
                    notify("WATCHDOG=1");
                }
                Ok(Err(e)) => {
                    tracing::error!(error = %e, "self-check failed; withholding the watchdog ping")
                }
                Err(_) => tracing::error!("self-check timed out; withholding the watchdog ping"),
            }
        }
    });
}

pub fn stopping() {
    notify("STOPPING=1");
}

/// One real HTTP request to this process's own health endpoint.
async fn probe(listen: SocketAddr) -> io::Result<()> {
    let target = if listen.ip().is_unspecified() {
        SocketAddr::new(
            if listen.is_ipv4() {
                std::net::Ipv4Addr::LOCALHOST.into()
            } else {
                std::net::Ipv6Addr::LOCALHOST.into()
            },
            listen.port(),
        )
    } else {
        listen
    };
    let mut stream = tokio::net::TcpStream::connect(target).await?;
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut head = [0u8; 12];
    stream.read_exact(&mut head).await?;
    if &head == b"HTTP/1.1 200" {
        Ok(())
    } else {
        Err(io::Error::other("health endpoint did not answer 200"))
    }
}
