//! Tailscale, through its CLI (plan 20261102_03, decision 2; the reading
//! moved here from `link/tailscale.rs`). Built with the `vpn-tailscale`
//! feature. It runs nothing: each operation is a [`Task`] whose commands
//! the driver runs.
//!
//! * The CLI is `tailscale` on `PATH`, else Homebrew's or `/usr/local`'s,
//!   else the macOS app's, in `/Applications` or `~/Applications`
//!   ([`candidates`]): a daemon started over SSH or by launchd may not have
//!   Homebrew on its `PATH`. The driver looks (the first candidate that is
//!   an executable file) and passes what it found, or `None`.
//! * `running` and the machine's name: `tailscale status --json`
//!   (`BackendState == "Running"`, `Self.DNSName` without its final dot).
//! * `forwards`: `tailscale serve status --json` has a TCP handler for the
//!   port to `127.0.0.1:<port>`.
//! * `forward`: `tailscale serve --bg --tcp <port> tcp://127.0.0.1:<port>`.
//! * Each command has [`TIMEOUT`]; not answering in time is an error.
//! * A program the driver cannot find (`NotFound`) is Tailscale not
//!   installed, as is having no program at all.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

use crate::task::{self, CommandSpec, Ran, Step, Task};
use crate::{VpnAddress, VpnError};

/// How long each `tailscale` command may take.
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// The macOS app's CLI, when `tailscale` is not on `PATH`.
pub const APP_CLI: &str = "/Applications/Tailscale.app/Contents/MacOS/Tailscale";
/// Where `tailscale` is installed when it is not on `PATH`: Homebrew on
/// Apple silicon, then on Intel and other installs.
pub const INSTALLED_CLIS: [&str; 2] = ["/opt/homebrew/bin/tailscale", "/usr/local/bin/tailscale"];

/// Where to look for the CLI, in order: each `PATH` directory, then
/// [`INSTALLED_CLIS`], then the app's in `/Applications`, then in
/// `<home>/Applications`.
pub fn candidates(path: Option<&std::ffi::OsStr>, home: Option<&Path>) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = path
        .map(|p| {
            std::env::split_paths(p)
                .map(|dir| dir.join("tailscale"))
                .collect()
        })
        .unwrap_or_default();
    found.extend(INSTALLED_CLIS.iter().map(PathBuf::from));
    found.push(PathBuf::from(APP_CLI));
    if let Some(home) = home {
        found.push(home.join("Applications/Tailscale.app/Contents/MacOS/Tailscale"));
    }
    found
}

/// Tailscale through its CLI.
#[derive(Debug, Clone)]
pub struct Tailscale {
    /// `None`: not installed.
    program: Option<PathBuf>,
    timeout: Duration,
}

/// What a `tailscale` command gave: on failure, its stderr, else its
/// stdout, trimmed.
enum Said {
    Missing,
    Done {
        success: bool,
        stdout: Vec<u8>,
        stderr: String,
    },
}

impl Tailscale {
    /// The CLI at `program` (`None`: not installed), each command limited
    /// to `timeout`.
    pub(crate) fn new(program: Option<PathBuf>, timeout: Duration) -> Tailscale {
        Tailscale { program, timeout }
    }

    /// The CLI it runs, if there is one.
    pub fn program(&self) -> Option<&Path> {
        self.program.as_deref()
    }

    /// Each command's timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// The arguments of `forward` for `port`.
    pub fn forward_args(port: u16) -> Vec<String> {
        vec![
            "serve".to_string(),
            "--bg".to_string(),
            "--tcp".to_string(),
            port.to_string(),
            format!("tcp://127.0.0.1:{port}"),
        ]
    }

    fn run<T: 'static>(
        &self,
        args: Vec<String>,
        then: impl FnOnce(Result<Said, VpnError>) -> Step<T> + Send + 'static,
    ) -> Step<T> {
        let command_line = format!("tailscale {}", args.join(" "));
        let Some(program) = &self.program else {
            return then(Ok(Said::Missing));
        };
        let spec = CommandSpec {
            program: program.clone(),
            args: args.into_iter().map(Into::into).collect(),
            env: Vec::new(),
            timeout: Some(self.timeout),
        };
        task::run(spec, command_line, move |ran| {
            then(ran.map(|ran| match ran {
                Ran::Missing => Said::Missing,
                Ran::Done {
                    status,
                    stdout,
                    stderr,
                } => Said::Done {
                    success: status.success(),
                    stderr: {
                        let stderr = String::from_utf8_lossy(&stderr).trim().to_string();
                        if stderr.is_empty() {
                            // `tailscale serve` says some things on stdout.
                            String::from_utf8_lossy(&stdout).trim().to_string()
                        } else {
                            stderr
                        }
                    },
                    stdout,
                },
            }))
        })
    }

    /// `tailscale status --json`, `None` when not installed or it fails
    /// (tailscaled not running).
    fn status<T: 'static>(
        &self,
        then: impl FnOnce(Result<Option<Value>, VpnError>) -> Step<T> + Send + 'static,
    ) -> Step<T> {
        let args = vec!["status".to_string(), "--json".to_string()];
        self.run(args, move |said| {
            then(said.and_then(|said| match said {
                Said::Missing => Ok(None),
                Said::Done { success: false, .. } => Ok(None),
                Said::Done { stdout, .. } => serde_json::from_slice(&stdout).map(Some).map_err(
                    |e| VpnError {
                        command: "tailscale status --json".to_string(),
                        message: format!("not JSON: {e}"),
                    },
                ),
            }))
        })
    }

    /// Whether Tailscale is installed and up.
    pub fn running(&self) -> Task<bool> {
        self.status(|status| Step::Done(status.map(|s| s.as_ref().is_some_and(is_running))))
            .into()
    }

    /// This machine's Tailscale name, with `port`, when it is up.
    pub fn address(&self, port: u16) -> Task<Option<VpnAddress>> {
        self.status(move |status| {
            Step::Done(status.map(|status| {
                status
                    .filter(is_running)
                    .and_then(|status| self_dns_name(&status))
                    .map(|host| VpnAddress { host, port })
            }))
        })
        .into()
    }

    /// Whether `tailscale serve` already forwards `port`.
    pub fn forwards(&self, port: u16) -> Task<bool> {
        let args = ["serve", "status", "--json"].map(String::from).to_vec();
        self.run(args, move |said| {
            Step::Done(said.and_then(|said| match said {
                Said::Missing => Ok(false),
                Said::Done {
                    success: false,
                    stderr,
                    ..
                } => Err(VpnError {
                    command: "tailscale serve status --json".to_string(),
                    message: stderr,
                }),
                Said::Done { stdout, .. } => {
                    // No configuration prints nothing, or `{}`.
                    if stdout.iter().all(u8::is_ascii_whitespace) {
                        return Ok(false);
                    }
                    let serve: Value = serde_json::from_slice(&stdout).map_err(|e| VpnError {
                        command: "tailscale serve status --json".to_string(),
                        message: format!("not JSON: {e}"),
                    })?;
                    Ok(forward_present(&serve, port))
                }
            }))
        })
        .into()
    }

    /// Forward `port` on this machine's Tailscale address to
    /// `127.0.0.1:<port>`.
    pub fn forward(&self, port: u16) -> Task<()> {
        let command = self.forward_command(port);
        self.run(Tailscale::forward_args(port), move |said| {
            Step::Done(said.and_then(|said| match said {
                Said::Missing => Err(VpnError {
                    command,
                    message: "tailscale is not installed".to_string(),
                }),
                Said::Done { success: true, .. } => Ok(()),
                Said::Done { stderr, .. } => Err(VpnError {
                    command,
                    message: stderr,
                }),
            }))
        })
        .into()
    }

    /// The command [`forward`](Self::forward) runs, to print for running
    /// by hand.
    pub fn forward_command(&self, port: u16) -> String {
        format!("tailscale {}", Tailscale::forward_args(port).join(" "))
    }
}

/// `BackendState == "Running"` in `tailscale status --json`.
pub fn is_running(status: &Value) -> bool {
    status.get("BackendState").and_then(Value::as_str) == Some("Running")
}

/// `Self.DNSName` from `tailscale status --json`, without the final dot.
pub fn self_dns_name(status: &Value) -> Option<String> {
    let name = status.get("Self")?.get("DNSName")?.as_str()?;
    let name = name.trim_end_matches('.');
    (!name.is_empty()).then(|| name.to_string())
}

/// Whether `tailscale serve status --json` forwards TCP `port` to
/// `127.0.0.1:<port>`. Looks at every `TCP` map, wherever it is nested
/// (foreground sessions and services nest their own).
pub fn forward_present(serve: &Value, port: u16) -> bool {
    match serve {
        Value::Object(map) => map.iter().any(|(key, value)| {
            (key == "TCP" && tcp_map_forwards(value, port)) || forward_present(value, port)
        }),
        Value::Array(items) => items.iter().any(|v| forward_present(v, port)),
        _ => false,
    }
}

fn tcp_map_forwards(tcp: &Value, port: u16) -> bool {
    let Some(handler) = tcp.get(port.to_string()) else {
        return false;
    };
    handler
        .get("TCPForward")
        .and_then(Value::as_str)
        .map(|target| {
            let target = target.strip_prefix("tcp://").unwrap_or(target);
            target == format!("127.0.0.1:{port}") || target == format!("localhost:{port}")
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {

    #[test]
    fn the_cli_is_looked_for_on_path_then_homebrew_then_the_app() {
        let path = std::ffi::OsString::from("/a:/b");
        let got = candidates(Some(&path), Some(Path::new("/Users/u")));
        let want: Vec<PathBuf> = [
            "/a/tailscale",
            "/b/tailscale",
            "/opt/homebrew/bin/tailscale",
            "/usr/local/bin/tailscale",
            APP_CLI,
            "/Users/u/Applications/Tailscale.app/Contents/MacOS/Tailscale",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        assert_eq!(got, want);
        // No PATH and no home: the installed places and the app's.
        assert_eq!(candidates(None, None).len(), 3);
    }

    use super::*;
    use serde_json::json;

    // JSON written by hand, in the shape `tailscale status --json` and
    // `tailscale serve status --json` give; no real Tailscale is run.

    #[test]
    fn a_running_status_gives_the_name_without_its_dot() {
        let status = json!({
            "Version": "1.76.1",
            "BackendState": "Running",
            "Self": {"DNSName": "mini.tail1a2b3c.ts.net.", "HostName": "mini"}
        });
        assert!(is_running(&status));
        assert_eq!(
            self_dns_name(&status).as_deref(),
            Some("mini.tail1a2b3c.ts.net")
        );
    }

    #[test]
    fn a_stopped_status_is_not_running() {
        let status = json!({"BackendState": "Stopped", "Self": {"DNSName": ""}});
        assert!(!is_running(&status));
        assert_eq!(self_dns_name(&status), None);
        assert!(!is_running(&json!({"BackendState": "NeedsLogin"})));
        assert!(!is_running(&json!({})));
        assert_eq!(self_dns_name(&json!({})), None);
    }

    #[test]
    fn serve_status_with_and_without_the_tcp_handler() {
        assert!(!forward_present(&json!({}), 7347));
        assert!(!forward_present(
            &json!({
                "TCP": {"443": {"HTTPS": true}},
                "Web": {"host:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8787"}}}}
            }),
            7347
        ));
        assert!(forward_present(
            &json!({"TCP": {"443": {"HTTPS": true}, "7347": {"TCPForward": "127.0.0.1:7347"}}}),
            7347
        ));
        // Nested, as a foreground session is; with the scheme.
        assert!(forward_present(
            &json!({"Foreground": {"abc": {"TCP": {"7347": {"TCPForward": "tcp://127.0.0.1:7347"}}}}}),
            7347
        ));
        // A forward elsewhere is not the link's.
        assert!(!forward_present(
            &json!({"TCP": {"7347": {"TCPForward": "127.0.0.1:9999"}}}),
            7347
        ));
        // Another port.
        assert!(forward_present(
            &json!({"TCP": {"7400": {"TCPForward": "127.0.0.1:7400"}}}),
            7400
        ));
        assert!(!forward_present(
            &json!({"TCP": {"7400": {"TCPForward": "127.0.0.1:7400"}}}),
            7347
        ));
    }

    #[test]
    fn the_forward_command() {
        assert_eq!(
            Tailscale::forward_args(7347),
            vec!["serve", "--bg", "--tcp", "7347", "tcp://127.0.0.1:7347"]
        );
        let ts = at("/nonexistent/tailscale", TIMEOUT);
        assert_eq!(
            ts.forward_command(7347),
            "tailscale serve --bg --tcp 7347 tcp://127.0.0.1:7347"
        );
        assert_eq!(TIMEOUT, Duration::from_secs(10));
    }

    use crate::task::VpnAction;
    use crate::task::recorded::{args, drive, not_found, output, timed_out};

    fn at(program: &str, timeout: Duration) -> Tailscale {
        Tailscale::new(Some(PathBuf::from(program)), timeout)
    }

    #[test]
    fn a_command_that_does_not_answer_in_time_is_an_error() {
        let ts = at("/opt/homebrew/bin/tailscale", Duration::from_millis(200));
        let (asked, got) = drive(ts.running(), |_| timed_out());
        match &asked[..] {
            [VpnAction::Run(spec)] => {
                assert_eq!(spec.timeout, Some(Duration::from_millis(200)));
                assert_eq!(spec.program, Path::new("/opt/homebrew/bin/tailscale"));
            }
            other => panic!("{other:?}"),
        }
        let err = got.unwrap_err();
        assert_eq!(err.command, "tailscale status --json");
        assert!(err.message.contains("did not finish"), "{err}");
        let err = drive(ts.forwards(7347), |_| timed_out()).1.unwrap_err();
        assert_eq!(err.command, "tailscale serve status --json");
        let err = drive(ts.forward(7347), |_| timed_out()).1.unwrap_err();
        assert_eq!(
            err.command,
            "tailscale serve --bg --tcp 7347 tcp://127.0.0.1:7347"
        );
        assert!(err.message.contains("did not finish"), "{err}");
    }

    /// The answers flankr's stand-in CLI gave, recorded: status running as
    /// `mini.ts.net.`, no serve configuration, and serve refused.
    fn recorded(action: &VpnAction) -> crate::task::Reply {
        match args(action).join(" ").as_str() {
            "status --json" => output(
                0,
                "{\"BackendState\":\"Running\",\"Self\":{\"DNSName\":\"mini.ts.net.\"}}\n",
                "",
            ),
            "serve status --json" => output(0, "{}\n", ""),
            "serve --bg --tcp 7347 tcp://127.0.0.1:7347" => {
                output(1, "", "Serve is not enabled on your tailnet.\n")
            }
            other => panic!("unexpected command: {other}"),
        }
    }

    #[test]
    fn recorded_output_is_read_and_the_arguments_are_the_forward() {
        let ts = at("/opt/homebrew/bin/tailscale", TIMEOUT);
        assert!(drive(ts.running(), recorded).1.unwrap());
        assert_eq!(
            drive(ts.address(7347), recorded).1.unwrap(),
            Some(VpnAddress {
                host: "mini.ts.net".into(),
                port: 7347
            })
        );
        assert!(!drive(ts.forwards(7347), recorded).1.unwrap());
        let (asked, got) = drive(ts.forward(7347), recorded);
        assert_eq!(
            got.unwrap_err().message,
            "Serve is not enabled on your tailnet."
        );
        assert_eq!(
            args(&asked[0]),
            ["serve", "--bg", "--tcp", "7347", "tcp://127.0.0.1:7347"]
        );
        match &asked[0] {
            VpnAction::Run(spec) => {
                assert!(spec.env.is_empty());
                assert_eq!(spec.timeout, Some(TIMEOUT));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_stopped_daemon_and_serve_on_stdout() {
        let ts = at("/usr/local/bin/tailscale", TIMEOUT);
        // tailscaled not running: status fails, which is not running.
        let failing = |_: &VpnAction| output(1, "", "failed to connect to local tailscaled\n");
        assert!(!drive(ts.running(), failing).1.unwrap());
        assert_eq!(drive(ts.address(7347), failing).1.unwrap(), None);
        // serve says why on stdout.
        let err = drive(ts.forward(7347), |_| output(1, "Serve is off\n", ""))
            .1
            .unwrap_err();
        assert_eq!(err.message, "Serve is off");
        assert!(drive(ts.forward(7347), |_| output(0, "", "")).1.is_ok());
    }

    #[test]
    fn not_installed_is_not_running() {
        // No program: nothing is asked of the driver.
        let ts = Tailscale::new(None, TIMEOUT);
        let (asked, running) = drive(ts.running(), |a| panic!("asked {a:?}"));
        assert!(asked.is_empty());
        assert!(!running.unwrap());
        assert!(ts.address(7347).is_done());
        assert_eq!(ts.address(7347).into_result().unwrap(), None);
        assert!(!ts.forwards(7347).into_result().unwrap());
        assert!(ts.forward(7347).into_result().is_err());
        // A program the driver cannot find: the same.
        let ts = at("/nonexistent/hltest/tailscale", TIMEOUT);
        assert!(!drive(ts.running(), |_| not_found()).1.unwrap());
        assert_eq!(drive(ts.address(7347), |_| not_found()).1.unwrap(), None);
        assert!(!drive(ts.forwards(7347), |_| not_found()).1.unwrap());
        assert_eq!(
            drive(ts.forward(7347), |_| not_found())
                .1
                .unwrap_err()
                .message,
            "tailscale is not installed"
        );
    }
}
