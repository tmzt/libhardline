//! libhardline's tokio adapter.
//!
//! * [`ThisMachine`]: libhardline-server's [`Machine`](libhardline_server::machine::Machine)
//!   for the machine this runs on.
//! * [`vpn`]: drives libhardline-vpn's tasks, running their commands with
//!   `tokio::process` and reading their files with `tokio::fs`.

mod machine;
pub mod vpn;

pub use machine::ThisMachine;
