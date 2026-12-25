//! The desktop interface: `homebase-desktop`.
//!
//! Everything it knows and does lives in `homebase-app-state`, as for the
//! terminal interface. This crate finds the gateway ([`connect`]), keeps a
//! session with it going beside the window ([`app`]) and turns the model
//! into a window ([`view`]).
//!
//! For now the window only reads: it shows what the terminal interface
//! shows and offers none of its changes.

pub mod app;
pub mod connect;
pub mod view;
