//! The state of a homebase client, independent of how it is drawn.
//!
//! A terminal or desktop interface holds a [`Model`], turns input into
//! [`Action`]s, passes every [`Msg`] to [`update`], hands the [`Command`]s it
//! returns to a [`Runtime`], and draws the model. Nothing here knows about
//! terminals or windows, and nothing an interface does should need logic that
//! is not here.

// Messages and dialogs are few and short-lived (a handful a second at most),
// so plain values that are easy to build and match on beat boxed ones.
#![allow(clippy::large_enum_variant)]

pub mod describe;
pub mod format;
mod model;
mod runtime;
mod update;

pub use model::*;
pub use runtime::{Runtime, Session};
pub use update::{Action, Command, Loaded, Msg, Outcome, load_usage, update};
