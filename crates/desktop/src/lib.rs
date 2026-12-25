//! The desktop interface: `homebase-desktop`.
//!
//! Everything it knows and does lives in `homebase-app-state`, as for the
//! terminal interface. This crate finds the gateway or asks for one
//! ([`connect`], [`ask`]), remembers it ([`remember`]), keeps a session
//! with it going beside the window ([`app`]) and turns the model into a
//! window ([`view`], and [`dialog`] for what opens in front of it).

pub mod app;
pub mod ask;
pub mod connect;
pub mod dialog;
pub mod remember;
pub mod view;
