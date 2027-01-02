//! homebase: a self-hosted passthrough gateway for inference providers.
//!
//! The data plane routes `/<provider>/...` to a registered provider, swaps the
//! caller's gateway key for the provider's key, and forwards request and
//! response bodies as untouched byte streams. The registry behind it lives in
//! a small database and is managed through the admin API (`/api/v1`).

pub mod admin;
mod admit;
mod asked;
mod audio;
pub mod balance;
mod body;
mod clientcfg;
pub mod config;
pub mod crypto;
pub mod discover;
pub mod events;
mod form;
mod gate;
pub mod gateway;
pub mod kms;
mod ledger;
pub mod lifecycle;
pub mod limits;
pub mod mcp;
mod metrics;
mod pages;
pub mod paths;
mod proxy;
pub mod remote;
pub mod route;
mod rpc;
pub mod scope;
pub mod secret;
pub mod server;
pub mod service;
mod session;
pub mod sigv4;
mod store;
pub mod tailnet;
pub mod templates;
mod tools;
pub mod tui;
mod unified;
mod upstream;
mod usage;

pub use config::Config;
pub use gateway::{Gateway, StateLocation};
pub use server::serve;
