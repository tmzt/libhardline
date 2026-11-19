//! Bitmot's raw TCP edge-node relay, kept as a persistent user service.
//! Built with the `vpn-bitmot` feature.
//!
//! * The relay is `<bitmot> io1 relay --node <endpoint> --tcp
//!   <public port>=127.0.0.1:<port>`, run as the user service
//!   [`Bitmot::service_spec`], whose id is the tunnel's job id
//!   (`<service prefix>.bitmot`) and whose output goes to
//!   `<state dir>/vpn.bitmot.log`.
//! * Its public address is the host the relay announces in that log:
//!   `relay: edge node '<endpoint>' is live on <host>`.
//! * The edge node must declare a TCP forward for the public port
//!   ([`Bitmot::ensure_public_forward`]): `<bitmot> io1 edge forward list
//!   <endpoint> --json`, then, if none covers the port, `<bitmot> io1 edge
//!   forward add <endpoint> tcp <public port> --label <label>`. A forward
//!   covering the port under another label is refused, naming that label;
//!   one under this label, or with no label, is this tunnel's.
//!
//! It runs nothing: each operation is a [`Task`] whose commands, service
//! actions and file reads the driver carries out.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::task::{self, CommandSpec, Ran, ServiceSpec, ServiceState, Step, Task, VpnAction};
use crate::{VpnAddress, VpnError};

/// The public TCP port when the app sets none. Port 443 is reachable on
/// networks that block the link's local high-numbered port.
pub const PUBLIC_PORT: u16 = 443;
/// Where the executable is under the home directory, unless set.
pub const EXECUTABLE_IN_HOME: &str = ".local/bin/bitmot";
/// The `PATH` the relay's service runs with.
pub const SERVICE_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// One entry of `bitmot io1 edge forward list <endpoint> --json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct EdgeForward {
    /// `tcp` or `udp`.
    pub protocol: String,
    /// The first public port.
    #[serde(rename = "portFirst")]
    pub port_first: u16,
    /// The last public port.
    #[serde(rename = "portLast")]
    pub port_last: u16,
    /// The label given with `--label`, if any.
    #[serde(default)]
    pub label: Option<String>,
}

/// Who holds the public port on the edge node.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Holder {
    /// A forward under this tunnel's label, or with none.
    Us,
    /// A forward under another label.
    Other(String),
    /// No forward covers it.
    Nobody,
}

/// Bitmot raw relay for one edge-node name.
#[derive(Debug, Clone)]
pub struct Bitmot {
    pub(crate) endpoint: String,
    pub(crate) executable: PathBuf,
    pub(crate) home: PathBuf,
    pub(crate) state_dir: PathBuf,
    pub(crate) label: String,
    pub(crate) job_id: String,
    pub(crate) public_port: u16,
}

impl Bitmot {
    /// The edge node's name, as given to `--node`.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// The `bitmot` executable.
    pub fn executable(&self) -> &Path {
        &self.executable
    }

    /// The public TCP port the relay listens on at the edge.
    pub fn public_port(&self) -> u16 {
        self.public_port
    }

    /// The edge forward's label.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The relay service's id, `<service prefix>.bitmot`.
    pub fn job_id(&self) -> &str {
        &self.job_id
    }

    /// The relay's log: `<state dir>/vpn.bitmot.log`.
    pub fn log_path(&self) -> PathBuf {
        self.state_dir.join("vpn.bitmot.log")
    }

    /// The relay's arguments: the public port to the local link `port`.
    pub fn args(&self, port: u16) -> Vec<OsString> {
        vec![
            "io1".into(),
            "relay".into(),
            "--node".into(),
            self.endpoint.clone().into(),
            "--tcp".into(),
            format!("{}=127.0.0.1:{port}", self.public_port).into(),
        ]
    }

    /// The persistent service specification, with no credentials.
    pub fn service_spec(&self, port: u16) -> ServiceSpec {
        let log = self.log_path();
        ServiceSpec {
            id: self.job_id.clone(),
            program: self.executable.clone(),
            args: self.args(port),
            working_dir: self.home.clone(),
            env: vec![
                ("HOME".into(), self.home.as_os_str().to_os_string()),
                ("PATH".into(), SERVICE_PATH.into()),
            ],
            stdout: log.clone(),
            stderr: log,
            keep_alive: true,
        }
    }

    /// The relay's command line, to print for running by hand.
    pub fn command(&self, port: u16) -> String {
        let mut text = self.executable.display().to_string();
        for arg in self.args(port) {
            text.push(' ');
            text.push_str(&shell_quote(&arg.to_string_lossy()));
        }
        text
    }

    fn cli(&self, args: &[&str]) -> (CommandSpec, String) {
        let mut text = self.executable.display().to_string();
        for arg in args {
            text.push(' ');
            text.push_str(&shell_quote(arg));
        }
        let spec = CommandSpec {
            program: self.executable.clone(),
            args: args.iter().map(OsString::from).collect(),
            env: Vec::new(),
            timeout: None,
        };
        (spec, text)
    }

    fn list(&self) -> (CommandSpec, String) {
        self.cli(&["io1", "edge", "forward", "list", &self.endpoint, "--json"])
    }

    fn add(&self) -> (CommandSpec, String) {
        let port = self.public_port.to_string();
        self.cli(&[
            "io1",
            "edge",
            "forward",
            "add",
            &self.endpoint,
            "tcp",
            &port,
            "--label",
            &self.label,
        ])
    }

    /// `bitmot io1 edge forward list <endpoint> --json`.
    pub fn list_command(&self) -> CommandSpec {
        self.list().0
    }

    /// `bitmot io1 edge forward add <endpoint> tcp <public port> --label
    /// <label>`.
    pub fn add_command(&self) -> CommandSpec {
        self.add().0
    }

    /// Read the edge node's forwards and tell who holds the public port.
    fn holder<T: 'static>(
        &self,
        then: impl FnOnce(Result<Holder, VpnError>) -> Step<T> + Send + 'static,
    ) -> Step<T> {
        let (spec, command) = self.list();
        let (label, public_port) = (self.label.clone(), self.public_port);
        task::run(spec, command.clone(), move |ran| {
            then(ran.and_then(|ran| {
                match ran {
                    Ran::Done { status, stdout, .. } if status.success() => parse_forwards(&stdout)
                        .map(|forwards| holder(&forwards, public_port, &label))
                        .map_err(|e| VpnError {
                            command,
                            message: format!("invalid forward list: {e}"),
                        }),
                    Ran::Done {
                        status,
                        stdout,
                        stderr,
                    } => Err(VpnError {
                        command,
                        message: output_message(&status.to_string(), &stdout, &stderr),
                    }),
                    Ran::Missing => Err(VpnError {
                        command,
                        message: not_found(),
                    }),
                }
            }))
        })
    }

    fn held_error(&self, other: &str) -> VpnError {
        VpnError {
            command: self.list().1,
            message: format!(
                "TCP port {} on '{}' is held by the edge forward labelled '{other}', not '{}'",
                self.public_port, self.endpoint, self.label
            ),
        }
    }

    fn ensure_then<T: 'static>(
        &self,
        then: impl FnOnce(Result<(), VpnError>) -> Step<T> + Send + 'static,
    ) -> Step<T> {
        let me = self.clone();
        self.holder(move |held| match held {
            Err(e) => then(Err(e)),
            Ok(Holder::Us) => then(Ok(())),
            Ok(Holder::Other(other)) => then(Err(me.held_error(&other))),
            Ok(Holder::Nobody) => {
                let (spec, command) = me.add();
                task::run(spec, command.clone(), move |ran| {
                    let failed = match ran {
                        Ok(Ran::Done { status, .. }) if status.success() => return then(Ok(())),
                        Ok(Ran::Done {
                            status,
                            stdout,
                            stderr,
                        }) => output_message(&status.to_string(), &stdout, &stderr),
                        Ok(Ran::Missing) => not_found(),
                        Err(e) => return then(Err(e)),
                    };
                    // Another run may have added it meanwhile.
                    me.holder(move |held| match held {
                        Ok(Holder::Us) => then(Ok(())),
                        _ => then(Err(VpnError {
                            command,
                            message: failed,
                        })),
                    })
                })
            }
        })
    }

    /// Make sure the edge node forwards the public TCP port, adding the
    /// forward under this tunnel's label if none covers it. Refused,
    /// naming the other label, when another label holds the port.
    pub fn ensure_public_forward(&self) -> Task<()> {
        self.ensure_then(Step::Done).into()
    }

    fn status_then<T: 'static>(
        &self,
        port: u16,
        then: impl FnOnce(Result<ServiceState, VpnError>) -> Step<T> + Send + 'static,
    ) -> Step<T> {
        task::service(
            VpnAction::ServiceStatus(self.service_spec(port)),
            self.command(port),
            then,
        )
    }

    fn running_then<T: 'static>(
        &self,
        port: u16,
        then: impl FnOnce(Result<bool, VpnError>) -> Step<T> + Send + 'static,
    ) -> Step<T> {
        let command = self.command(port);
        self.status_then(port, move |state| {
            then(state.and_then(|state| match state {
                ServiceState::Unsupported(message) | ServiceState::Failed(message) => {
                    Err(VpnError { command, message })
                }
                _ => Ok(true),
            }))
        })
    }

    /// Whether the relay's service can be used: an error when the platform
    /// has none or it failed. `port` is the link's local port, which the
    /// service specification carries.
    pub fn running(&self, port: u16) -> Task<bool> {
        self.running_then(port, Step::Done).into()
    }

    /// The host the relay announced, with the public port.
    pub fn address(&self, port: u16) -> Task<Option<VpnAddress>> {
        let me = self.clone();
        self.running_then(port, move |running| match running {
            Err(e) => Step::Done(Err(e)),
            Ok(false) => Step::Done(Ok(None)),
            Ok(true) => {
                let command = me.command(port);
                task::read_file(me.log_path(), command.clone(), move |log| {
                    Step::Done(log.and_then(|log| {
                        let host = log
                            .and_then(|log| announced_host(&me.endpoint, &log))
                            .ok_or_else(|| VpnError {
                                command,
                                message: "the Bitmot relay has not announced its public host yet"
                                    .to_string(),
                            })?;
                        Ok(Some(VpnAddress {
                            host,
                            port: me.public_port,
                        }))
                    }))
                })
            }
        })
        .into()
    }

    /// Whether the relay is running and the edge node forwards the public
    /// port under this tunnel's label. Another label holding it is an
    /// error naming that label.
    pub fn forwards(&self, port: u16) -> Task<bool> {
        let me = self.clone();
        self.status_then(port, move |state| match state {
            Err(e) => Step::Done(Err(e)),
            Ok(ServiceState::Running { .. }) => {
                let again = me.clone();
                me.holder(move |held| {
                    Step::Done(held.and_then(|held| match held {
                        Holder::Us => Ok(true),
                        Holder::Nobody => Ok(false),
                        Holder::Other(other) => Err(again.held_error(&other)),
                    }))
                })
            }
            Ok(_) => Step::Done(Ok(false)),
        })
        .into()
    }

    /// Make sure of the public forward, then that the relay's service runs.
    pub fn forward(&self, port: u16) -> Task<()> {
        let me = self.clone();
        self.ensure_then(move |ensured| {
            if let Err(e) = ensured {
                return Step::Done(Err(e));
            }
            let command = me.command(port);
            task::service(
                VpnAction::EnsureService(me.service_spec(port)),
                command.clone(),
                move |state| {
                    Step::Done(state.and_then(|state| match state {
                        ServiceState::Unsupported(_) | ServiceState::Failed(_) => Err(VpnError {
                            command,
                            message: state.description(),
                        }),
                        _ => Ok(()),
                    }))
                },
            )
        })
        .into()
    }

    /// The relay's command line, as [`command`](Self::command).
    pub fn forward_command(&self, port: u16) -> String {
        self.command(port)
    }
}

/// The forwards in `bitmot io1 edge forward list <endpoint> --json`'s
/// output.
pub fn parse_forwards(stdout: &[u8]) -> Result<Vec<EdgeForward>, serde_json::Error> {
    serde_json::from_slice(stdout)
}

/// Whether `forward` is TCP and covers `port`.
pub fn covers(forward: &EdgeForward, port: u16) -> bool {
    forward.protocol.eq_ignore_ascii_case("tcp")
        && forward.port_first <= port
        && port <= forward.port_last
}

fn holder(forwards: &[EdgeForward], port: u16, label: &str) -> Holder {
    let mut other = None;
    for forward in forwards.iter().filter(|f| covers(f, port)) {
        match forward.label.as_deref().filter(|l| !l.is_empty()) {
            None => return Holder::Us,
            Some(l) if l == label => return Holder::Us,
            Some(l) => other = other.or_else(|| Some(l.to_string())),
        }
    }
    other.map_or(Holder::Nobody, Holder::Other)
}

/// The host in the latest `relay: edge node '<endpoint>' is live on
/// <host>` line of the relay's log.
pub fn announced_host(endpoint: &str, log: &str) -> Option<String> {
    let prefix = format!("relay: edge node '{endpoint}' is live on ");
    log.lines().rev().find_map(|line| {
        line.strip_prefix(&prefix)
            .and_then(|rest| rest.split_whitespace().next())
            .filter(|host| !host.is_empty())
            .map(str::to_string)
    })
}

/// What a failed command said: its stderr, else its stdout, else its exit
/// status (`status` as `ExitStatus`'s `Display` gives it).
fn output_message(status: &str, stdout: &[u8], stderr: &[u8]) -> String {
    let stderr = String::from_utf8_lossy(stderr).trim().to_string();
    if !stderr.is_empty() {
        return stderr;
    }
    let stdout = String::from_utf8_lossy(stdout).trim().to_string();
    if !stdout.is_empty() {
        return stdout;
    }
    format!("command exited with {status}")
}

/// What `io::Error`'s `Display` says for a missing program.
fn not_found() -> String {
    std::io::Error::from(std::io::ErrorKind::NotFound).to_string()
}

fn shell_quote(value: &str) -> String {
    if value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':'))
    {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Vpn;
    use crate::task::recorded::{args, drive, exit, file, output, state};

    /// flankr's settings: prefix `dev.flankr.vpn`, label `flankr`, its
    /// state directory, under a home of `/Users/u`.
    fn flankr() -> Bitmot {
        Vpn::builder()
            .service_prefix("dev.flankr.vpn")
            .label("flankr")
            .home("/Users/u")
            .state_dir("/Users/u/.local/state/flankr/services")
            .bitmot("mynode.io1.io")
            .build()
            .unwrap()
            .bitmot()
            .unwrap()
            .clone()
    }

    fn strings(args: &[OsString]) -> Vec<&str> {
        args.iter().map(|a| a.to_str().unwrap()).collect()
    }

    #[test]
    fn flankrs_settings_give_todays_job_and_command_lines() {
        let bitmot = flankr();
        assert_eq!(bitmot.job_id(), "dev.flankr.vpn.bitmot");
        assert_eq!(bitmot.executable(), Path::new("/Users/u/.local/bin/bitmot"));
        // Today's `Bitmot::args` and `service_spec` (flankr
        // src/server/link/vpn/bitmot.rs), with HOME=/Users/u.
        assert_eq!(
            strings(&bitmot.args(7347)),
            [
                "io1",
                "relay",
                "--node",
                "mynode.io1.io",
                "--tcp",
                "443=127.0.0.1:7347"
            ]
        );
        let log = PathBuf::from("/Users/u/.local/state/flankr/services/vpn.bitmot.log");
        assert_eq!(
            bitmot.service_spec(7347),
            ServiceSpec {
                id: "dev.flankr.vpn.bitmot".to_string(),
                program: PathBuf::from("/Users/u/.local/bin/bitmot"),
                args: bitmot.args(7347),
                working_dir: PathBuf::from("/Users/u"),
                env: vec![
                    ("HOME".into(), "/Users/u".into()),
                    ("PATH".into(), "/usr/bin:/bin:/usr/sbin:/sbin".into()),
                ],
                stdout: log.clone(),
                stderr: log,
                keep_alive: true,
            }
        );
        assert_eq!(
            bitmot.command(7347),
            // `=` is quoted, as flankr's `shell_quote` does.
            "/Users/u/.local/bin/bitmot io1 relay --node mynode.io1.io --tcp '443=127.0.0.1:7347'"
        );
        assert!(!bitmot.command(7347).contains("--public"));
        let list = bitmot.list_command();
        assert_eq!(list.program, bitmot.executable());
        assert_eq!(
            strings(&list.args),
            ["io1", "edge", "forward", "list", "mynode.io1.io", "--json"]
        );
        assert_eq!(
            strings(&bitmot.add_command().args),
            [
                "io1",
                "edge",
                "forward",
                "add",
                "mynode.io1.io",
                "tcp",
                "443",
                "--label",
                "flankr"
            ]
        );
    }

    #[test]
    fn a_declared_tcp_range_covers_the_public_port_but_udp_does_not() {
        let forwards = parse_forwards(
            br#"[
                {"protocol":"tcp","portFirst":400,"portLast":500},
                {"protocol":"udp","portFirst":443,"portLast":443}
            ]"#,
        )
        .unwrap();
        assert!(covers(&forwards[0], PUBLIC_PORT));
        assert!(!covers(&forwards[1], PUBLIC_PORT));
    }

    #[test]
    fn announced_host_uses_the_latest_matching_relay_line() {
        let log = "\
relay: edge node 'other' is live on other.e.io1.io
relay: edge node 'mynode' is live on old.e.io1.io
relay: edge node 'mynode' is live on current.e.io1.io
";
        assert_eq!(
            announced_host("mynode", log).as_deref(),
            Some("current.e.io1.io")
        );
        assert_eq!(announced_host("missing", log), None);
    }

    /// An edge node with `forwards` (the list's JSON) whose `add` exits
    /// with `add`, and a relay service in `service`.
    fn edge(
        forwards: &'static str,
        add: i32,
        service: ServiceState,
    ) -> impl FnMut(&VpnAction) -> crate::task::Reply {
        move |action| match action {
            VpnAction::Run(_) if args(action)[3] == "list" => output(0, forwards, ""),
            VpnAction::Run(_) if args(action)[3] == "add" => {
                output(add, "", if add == 0 { "" } else { "forward add refused" })
            }
            VpnAction::EnsureService(_) | VpnAction::ServiceStatus(_) => state(service.clone()),
            other => panic!("{other:?}"),
        }
    }

    fn running() -> ServiceState {
        ServiceState::Running { pid: Some(4242) }
    }

    #[test]
    fn forwarding_adds_the_public_forward_then_starts_the_relay() {
        let bitmot = flankr();
        let (asked, got) = drive(bitmot.forward(7347), edge("[]\n", 0, running()));
        got.unwrap();
        assert_eq!(asked.len(), 3, "{asked:?}");
        assert_eq!(asked[0], VpnAction::Run(bitmot.list_command()));
        assert_eq!(asked[1], VpnAction::Run(bitmot.add_command()));
        assert_eq!(
            asked[2],
            VpnAction::EnsureService(bitmot.service_spec(7347))
        );
    }

    #[test]
    fn a_forward_already_ours_or_unlabelled_is_not_added_again() {
        let bitmot = flankr();
        for list in [
            r#"[{"protocol":"tcp","portFirst":443,"portLast":443,"label":"flankr"}]"#,
            // Declared by hand, with no label.
            r#"[{"protocol":"tcp","portFirst":443,"portLast":443}]"#,
        ] {
            let (asked, got) = drive(bitmot.forward(7347), edge(list, 1, running()));
            got.unwrap();
            assert_eq!(asked.len(), 2, "{asked:?}");
            assert!(matches!(asked[1], VpnAction::EnsureService(_)));
            assert!(
                drive(bitmot.forwards(7347), edge(list, 1, running()))
                    .1
                    .unwrap()
            );
        }
    }

    #[test]
    fn a_public_port_held_by_another_label_is_refused() {
        let bitmot = flankr();
        let list = r#"[
            {"protocol":"udp","portFirst":443,"portLast":443,"label":"flankr"},
            {"protocol":"tcp","portFirst":400,"portLast":500,"label":"hltest"}
        ]"#;
        let (asked, got) = drive(bitmot.forward(7347), edge(list, 0, running()));
        let err = got.unwrap_err();
        assert_eq!(asked.len(), 1, "nothing added or started: {asked:?}");
        assert!(err.message.contains("'hltest'"), "{err}");
        assert!(err.message.contains("443"), "{err}");
        assert_eq!(
            err.command,
            "/Users/u/.local/bin/bitmot io1 edge forward list mynode.io1.io --json"
        );
        assert!(
            drive(bitmot.ensure_public_forward(), edge(list, 0, running()))
                .1
                .is_err()
        );
        let err = drive(bitmot.forwards(7347), edge(list, 0, running()))
            .1
            .unwrap_err();
        assert!(err.message.contains("'hltest'"), "{err}");
    }

    #[test]
    fn a_failed_add_is_rechecked_before_it_is_an_error() {
        let bitmot = flankr();
        // The add fails and the list still has none: the add's error.
        let err = drive(bitmot.ensure_public_forward(), edge("[]", 1, running()))
            .1
            .unwrap_err();
        assert_eq!(err.message, "forward add refused");
        assert_eq!(
            err.command,
            "/Users/u/.local/bin/bitmot io1 edge forward add mynode.io1.io tcp 443 --label flankr"
        );
        // The add fails but ours was added meanwhile.
        let mut lists = 0;
        let (asked, got) = drive(bitmot.ensure_public_forward(), |action| {
            match args(action)[3].as_str() {
                "list" => {
                    lists += 1;
                    if lists == 1 {
                        output(0, "[]", "")
                    } else {
                        output(
                            0,
                            r#"[{"protocol":"tcp","portFirst":443,"portLast":443,"label":"flankr"}]"#,
                            "",
                        )
                    }
                }
                _ => output(1, "", "exists"),
            }
        });
        got.unwrap();
        assert_eq!(asked.len(), 3);
        // A failure with nothing on stderr or stdout names the status.
        let err = drive(bitmot.ensure_public_forward(), |action| {
            match args(action)[3].as_str() {
                "list" => output(0, "[]", ""),
                _ => output(2, "", ""),
            }
        })
        .1
        .unwrap_err();
        assert_eq!(err.message, format!("command exited with {}", exit(2)));
        // A list that is not JSON.
        let err = drive(bitmot.ensure_public_forward(), |_| output(0, "nope", ""))
            .1
            .unwrap_err();
        assert!(err.message.starts_with("invalid forward list: "), "{err}");
    }

    #[test]
    fn the_address_is_the_announced_host_on_the_public_port() {
        let bitmot = flankr();
        let log = "relay: edge node 'mynode.io1.io' is live on d1jc9964.e.io1.io\n";
        let (asked, got) = drive(bitmot.address(7347), |action| match action {
            VpnAction::ServiceStatus(_) => state(running()),
            VpnAction::ReadFile(_) => file(Some(log)),
            other => panic!("{other:?}"),
        });
        assert_eq!(
            got.unwrap(),
            Some(VpnAddress {
                host: "d1jc9964.e.io1.io".into(),
                port: 443
            })
        );
        assert_eq!(asked[1], VpnAction::ReadFile(bitmot.log_path()));
        // Not announced yet.
        let err = drive(bitmot.address(7347), |action| match action {
            VpnAction::ServiceStatus(_) => state(ServiceState::Loaded),
            _ => file(None),
        })
        .1
        .unwrap_err();
        assert_eq!(
            err.message,
            "the Bitmot relay has not announced its public host yet"
        );
    }

    #[test]
    fn running_and_forwards_follow_the_service() {
        let bitmot = flankr();
        assert!(
            drive(bitmot.running(7347), |_| state(ServiceState::Stopped))
                .1
                .unwrap()
        );
        let err = drive(bitmot.running(7347), |_| {
            state(ServiceState::Unsupported("no launchd".into()))
        })
        .1
        .unwrap_err();
        assert_eq!(err.message, "no launchd");
        assert_eq!(err.command, bitmot.command(7347));
        // Stopped: not forwarding, and the edge is not asked.
        let (asked, got) = drive(bitmot.forwards(7347), |_| state(ServiceState::Stopped));
        assert!(!got.unwrap());
        assert_eq!(asked.len(), 1);
        // The service failing to start is an error with its description.
        let err = drive(
            bitmot.forward(7347),
            edge("[]", 0, ServiceState::Failed("exit 78".into())),
        )
        .1
        .unwrap_err();
        assert_eq!(err.message, "failed: exit 78");
    }

    #[test]
    fn the_public_port_and_program_are_the_apps() {
        let vpn = Vpn::builder()
            .service_prefix("test.example.vpn")
            .label("hltest")
            .home("/home/t")
            .state_dir("/home/t/.local/state/hltest")
            .public_port(8443)
            .program("/opt/bitmot")
            .bitmot("edge.example.test")
            .build()
            .unwrap();
        let bitmot = vpn.bitmot().unwrap();
        assert_eq!(bitmot.job_id(), "test.example.vpn.bitmot");
        assert_eq!(bitmot.executable(), Path::new("/opt/bitmot"));
        assert_eq!(strings(&bitmot.args(7400))[5], "8443=127.0.0.1:7400");
        assert_eq!(strings(&bitmot.add_command().args)[6], "8443");
        // 443 held by another label does not matter on 8443.
        let list = r#"[{"protocol":"tcp","portFirst":443,"portLast":443,"label":"flankr"}]"#;
        let (asked, got) = drive(bitmot.ensure_public_forward(), edge(list, 0, running()));
        got.unwrap();
        assert_eq!(asked.len(), 2, "added on 8443: {asked:?}");
    }
}
