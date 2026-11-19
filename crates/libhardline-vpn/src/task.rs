//! What a provider asks its driver to do, and the task that asks it.
//!
//! A provider never runs anything. Each of its operations is a [`Task`]:
//! the driver (an adapter, or the app) reads [`Task::action`], carries it
//! out, answers with the matching `handle_*` method, and repeats until the
//! task has no action left; then [`Task::into_result`] gives the outcome.
//!
//! | Action | The driver | Answer with |
//! | --- | --- | --- |
//! | [`VpnAction::Run`] | runs the command: no shell, stdin closed, killed after its timeout | [`Task::handle_output`] or [`Task::handle_failure`] |
//! | [`VpnAction::EnsureService`] | installs and starts the user service if it is not running | [`Task::handle_service`] |
//! | [`VpnAction::ServiceStatus`] | reads the user service's state | [`Task::handle_service`] |
//! | [`VpnAction::ReadFile`] | reads the file as UTF-8 (lossy) | [`Task::handle_file`] |

// Without Bitmot, some helpers (services, files, or all of them with no
// provider) are unused.
#![cfg_attr(not(feature = "vpn-bitmot"), allow(dead_code))]

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::process::ExitStatus;
use std::time::Duration;

use crate::VpnError;

/// A command for the driver to run, never through a shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    /// The program: a path, or a name the driver looks up.
    pub program: PathBuf,
    /// Its arguments, passed as they are.
    pub args: Vec<OsString>,
    /// Set on top of the driver's own environment.
    pub env: Vec<(OsString, OsString)>,
    /// Kill it and answer [`CommandFailure::TimedOut`] after this long;
    /// `None` waits for it.
    pub timeout: Option<Duration>,
}

/// A persistent user service (a launchd job, a systemd user unit), as the
/// Bitmot relay needs one. It carries no credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    /// Stable service identity (and, on launchd, the job label).
    pub id: String,
    /// Absolute executable path.
    pub program: PathBuf,
    /// Fixed arguments, never interpreted by a shell.
    pub args: Vec<OsString>,
    /// Absolute working directory.
    pub working_dir: PathBuf,
    /// Restricted environment for the process.
    pub env: Vec<(OsString, OsString)>,
    /// Standard output log path.
    pub stdout: PathBuf,
    /// Standard error log path.
    pub stderr: PathBuf,
    /// Whether the supervisor should keep the process alive.
    pub keep_alive: bool,
}

/// A user service's state, as the driver's service backend reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceState {
    /// Running, with its process id when known.
    Running {
        /// The process id.
        pid: Option<u32>,
    },
    /// Loaded but not running.
    Loaded,
    /// Not loaded.
    Stopped,
    /// The backend failed, with its message.
    Failed(String),
    /// This platform has no user-service supervisor, with why.
    Unsupported(String),
}

impl ServiceState {
    /// Human-readable status suitable for a CLI.
    pub fn description(&self) -> String {
        match self {
            Self::Running { pid: Some(pid) } => format!("running (pid {pid})"),
            Self::Running { pid: None } => "running".to_string(),
            Self::Loaded => "loaded".to_string(),
            Self::Stopped => "stopped".to_string(),
            Self::Failed(message) => format!("failed: {message}"),
            Self::Unsupported(message) => format!("unsupported: {message}"),
        }
    }
}

/// A command that did not run to its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandFailure {
    /// It could not be started: the error's kind and message.
    Spawn {
        /// `NotFound` when the program is not there.
        kind: io::ErrorKind,
        /// The error, as `io::Error`'s `Display` gives it.
        message: String,
    },
    /// It ran past its [`CommandSpec::timeout`] and was killed.
    TimedOut,
}

impl CommandFailure {
    /// The failure to start a command with `error`.
    pub fn spawn(error: &io::Error) -> CommandFailure {
        CommandFailure::Spawn {
            kind: error.kind(),
            message: error.to_string(),
        }
    }
}

/// What a [`Task`] asks its driver to do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VpnAction {
    /// Run a command and give back its exit status and output.
    Run(CommandSpec),
    /// Make sure the user service is installed and running; give back its
    /// state after.
    EnsureService(ServiceSpec),
    /// Give back the user service's state.
    ServiceStatus(ServiceSpec),
    /// Give back a file's text, or `None` if it cannot be read.
    ReadFile(PathBuf),
}

/// The driver's answer to an action.
pub(crate) enum Reply {
    Output {
        status: ExitStatus,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
    Failure(CommandFailure),
    Service(Result<ServiceState, String>),
    File(Option<String>),
}

impl Reply {
    fn kind(&self) -> &'static str {
        match self {
            Reply::Output { .. } => "a command's output",
            Reply::Failure(_) => "a command's failure",
            Reply::Service(_) => "a service state",
            Reply::File(_) => "a file",
        }
    }
}

type Then<T> = Box<dyn FnOnce(Reply) -> Step<T> + Send>;

/// One step of a task: wait for an action's answer, or the outcome.
pub(crate) enum Step<T> {
    Wait(VpnAction, Then<T>),
    Done(Result<T, VpnError>),
}

impl<T> Step<T> {
    pub(crate) fn wait(
        action: VpnAction,
        then: impl FnOnce(Reply) -> Step<T> + Send + 'static,
    ) -> Self {
        Step::Wait(action, Box::new(then))
    }
}

/// One operation of a provider, driven by the caller. See the module
/// documentation.
pub struct Task<T> {
    step: Option<Step<T>>,
}

impl<T> fmt::Debug for Task<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Task")
            .field("action", &self.action())
            .finish_non_exhaustive()
    }
}

impl<T> From<Step<T>> for Task<T> {
    fn from(step: Step<T>) -> Self {
        Task { step: Some(step) }
    }
}

impl<T> Task<T> {
    /// A task that is already done.
    pub(crate) fn done(result: Result<T, VpnError>) -> Self {
        Step::Done(result).into()
    }

    /// What to do next, or `None` once the task is done.
    pub fn action(&self) -> Option<&VpnAction> {
        match &self.step {
            Some(Step::Wait(action, _)) => Some(action),
            _ => None,
        }
    }

    /// Whether the task is done.
    pub fn is_done(&self) -> bool {
        self.action().is_none()
    }

    /// The outcome. Called before the task is done, it is an error naming
    /// the action still waiting.
    pub fn into_result(self) -> Result<T, VpnError> {
        match self.step {
            Some(Step::Done(result)) => result,
            Some(Step::Wait(action, _)) => Err(VpnError {
                command: format!("{action:?}"),
                message: "the task was not finished".to_string(),
            }),
            None => Err(VpnError {
                command: String::new(),
                message: "the task was lost".to_string(),
            }),
        }
    }

    /// A [`VpnAction::Run`] command ran to its end.
    pub fn handle_output(&mut self, status: ExitStatus, stdout: &[u8], stderr: &[u8]) {
        self.reply(Reply::Output {
            status,
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
        });
    }

    /// A [`VpnAction::Run`] command did not run to its end.
    pub fn handle_failure(&mut self, failure: CommandFailure) {
        self.reply(Reply::Failure(failure));
    }

    /// A service action's answer: the state, or the backend's error.
    pub fn handle_service(&mut self, state: Result<ServiceState, String>) {
        self.reply(Reply::Service(state));
    }

    /// A [`VpnAction::ReadFile`]'s answer.
    pub fn handle_file(&mut self, text: Option<String>) {
        self.reply(Reply::File(text));
    }

    fn reply(&mut self, reply: Reply) {
        self.step = match self.step.take() {
            Some(Step::Wait(_, then)) => Some(then(reply)),
            // Done: an answer nobody asked for changes nothing.
            other => other,
        };
    }
}

/// What a command gave.
pub(crate) enum Ran {
    /// The program is not there.
    Missing,
    /// It ran to its end.
    Done {
        status: ExitStatus,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
}

/// Run `spec`, shown in errors as `command`, then go on with `then`.
pub(crate) fn run<T: 'static>(
    spec: CommandSpec,
    command: String,
    then: impl FnOnce(Result<Ran, VpnError>) -> Step<T> + Send + 'static,
) -> Step<T> {
    let timeout = spec.timeout;
    Step::wait(VpnAction::Run(spec), move |reply| {
        then(match reply {
            Reply::Output {
                status,
                stdout,
                stderr,
            } => Ok(Ran::Done {
                status,
                stdout,
                stderr,
            }),
            Reply::Failure(CommandFailure::Spawn {
                kind: io::ErrorKind::NotFound,
                ..
            }) => Ok(Ran::Missing),
            Reply::Failure(CommandFailure::Spawn { message, .. }) => {
                Err(VpnError { command, message })
            }
            Reply::Failure(CommandFailure::TimedOut) => Err(VpnError {
                command,
                message: match timeout {
                    Some(t) => format!("did not finish within {} s", t.as_secs_f32()),
                    None => "did not finish".to_string(),
                },
            }),
            other => Err(unexpected(command, &other)),
        })
    })
}

/// Ask for a service action, then go on with `then`.
pub(crate) fn service<T: 'static>(
    action: VpnAction,
    command: String,
    then: impl FnOnce(Result<ServiceState, VpnError>) -> Step<T> + Send + 'static,
) -> Step<T> {
    Step::wait(action, move |reply| {
        then(match reply {
            Reply::Service(Ok(state)) => Ok(state),
            Reply::Service(Err(message)) => Err(VpnError { command, message }),
            other => Err(unexpected(command, &other)),
        })
    })
}

/// Ask for a file's text, then go on with `then`.
pub(crate) fn read_file<T: 'static>(
    path: PathBuf,
    command: String,
    then: impl FnOnce(Result<Option<String>, VpnError>) -> Step<T> + Send + 'static,
) -> Step<T> {
    Step::wait(VpnAction::ReadFile(path), move |reply| {
        then(match reply {
            Reply::File(text) => Ok(text),
            other => Err(unexpected(command, &other)),
        })
    })
}

fn unexpected(command: String, reply: &Reply) -> VpnError {
    VpnError {
        command,
        message: format!("the driver answered with {}", reply.kind()),
    }
}

/// A recorded driver for tests: answers each action with `answer` and
/// keeps every action asked, in order. Nothing is run.
#[cfg(test)]
pub(crate) mod recorded {
    use super::*;

    /// An exit status with `code`.
    pub fn exit(code: i32) -> ExitStatus {
        use std::os::unix::process::ExitStatusExt;
        ExitStatus::from_raw(code << 8)
    }

    /// A command's recorded answer.
    pub fn output(code: i32, stdout: &str, stderr: &str) -> Reply {
        Reply::Output {
            status: exit(code),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    /// A command that is not there.
    pub fn not_found() -> Reply {
        Reply::Failure(CommandFailure::spawn(&io::Error::from(
            io::ErrorKind::NotFound,
        )))
    }

    /// A command that ran past its timeout.
    pub fn timed_out() -> Reply {
        Reply::Failure(CommandFailure::TimedOut)
    }

    /// A service state.
    pub fn state(state: ServiceState) -> Reply {
        Reply::Service(Ok(state))
    }

    /// A file's text.
    pub fn file(text: Option<&str>) -> Reply {
        Reply::File(text.map(str::to_string))
    }

    /// Drive `task` to its end.
    pub fn drive<T>(
        mut task: Task<T>,
        mut answer: impl FnMut(&VpnAction) -> Reply,
    ) -> (Vec<VpnAction>, Result<T, VpnError>) {
        let mut asked = Vec::new();
        while let Some(action) = task.action().cloned() {
            assert!(asked.len() < 32, "the task keeps asking: {asked:?}");
            let reply = answer(&action);
            asked.push(action);
            task.reply(reply);
        }
        (asked, task.into_result())
    }

    /// The arguments of a `Run`, as strings.
    pub fn args(action: &VpnAction) -> Vec<String> {
        match action {
            VpnAction::Run(spec) => spec
                .args
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect(),
            other => panic!("not a command: {other:?}"),
        }
    }
}
