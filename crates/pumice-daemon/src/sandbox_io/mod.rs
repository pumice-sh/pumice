mod exec;
mod file_copy;
mod guest_ops;
mod pty;
mod pty_viewer;

use pumice_proto::v1::RunInteractiveRequest;

pub(crate) use guest_ops::{
    install_mitm_ca, mount_guest_disk, run_internal_guest_exec, unmount_guest_disk,
};

pub(super) const DEFAULT_PTY_COLS: u16 = 80;
pub(super) const DEFAULT_PTY_ROWS: u16 = 24;
pub(super) const DEFAULT_PTY_TERM: &str = "xterm-256color";

/// Transport-neutral inbound item for an interactive command or persistent PTY session.
#[derive(Debug)]
pub enum InteractiveInput {
    /// Client request frame (stdin, stdin EOF, resize, etc.).
    Frame(RunInteractiveRequest),
    /// Inbound transport failed before a clean EOF.
    StreamError,
}
