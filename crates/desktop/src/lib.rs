//! The desktop interface: `homebase-desktop`.
//!
//! Everything it knows and does lives in `homebase-app-state`, as for the
//! terminal interface. This crate finds the gateway ([`connect`]), keeps a
//! session with it going beside the window ([`app`]) and turns the model
//! into a window ([`view`], and [`dialog`] for what opens in front of it).

pub mod app;
pub mod connect;
pub mod dialog;
pub mod view;
