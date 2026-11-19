//! Drives libhardline-vpn's [`Task`]s on tokio.
//!
//! [`drive`] carries out each [`VpnAction`] a task asks for until it is
//! done:
//!
//! | Action | How |
//! | --- | --- |
//! | [`VpnAction::Run`] | `tokio::process::Command`: no shell, the spec's environment on top of this process's, stdin closed, stdout and stderr captured; killed after the spec's timeout |
//! | [`VpnAction::ReadFile`] | `tokio::fs::read`, as UTF-8 (lossy); `None` when it cannot be read |
//! | [`VpnAction::EnsureService`], [`VpnAction::ServiceStatus`] | the caller's [`ServiceDriver`] |
//!
//! Commands run as flankr's Tailscale provider ran them: `kill_on_drop`,
//! under `tokio::time::timeout` when the spec has one.

use std::process::Stdio;

use libhardline_vpn::{
    CommandFailure, CommandSpec, ServiceSpec, ServiceState, Task, VpnAction, VpnError,
};

/// The app's user-service backend (launchd, systemd), which
/// [`VpnAction::EnsureService`] and [`VpnAction::ServiceStatus`] go to.
/// It is called from [`drive`]'s task and should not block for long.
pub trait ServiceDriver: Send + Sync {
    /// Install and start the service if it is not running; its state
    /// after, or the backend's error.
    fn ensure(&self, spec: &ServiceSpec) -> Result<ServiceState, String>;
    /// The service's state, or the backend's error.
    fn status(&self, spec: &ServiceSpec) -> Result<ServiceState, String>;
}

/// A [`ServiceDriver`] for an app with no service backend: every service
/// is [`ServiceState::Unsupported`]. Enough for providers that run only
/// commands, such as Tailscale.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoServices;

impl ServiceDriver for NoServices {
    fn ensure(&self, spec: &ServiceSpec) -> Result<ServiceState, String> {
        self.status(spec)
    }

    fn status(&self, _spec: &ServiceSpec) -> Result<ServiceState, String> {
        Ok(ServiceState::Unsupported(
            "no user-service backend".to_string(),
        ))
    }
}

/// Carry out `task`'s actions until it is done, then give its outcome.
pub async fn drive<T>(mut task: Task<T>, services: &dyn ServiceDriver) -> Result<T, VpnError> {
    while let Some(action) = task.action().cloned() {
        match action {
            VpnAction::Run(spec) => match run(&spec).await {
                Ok(output) => task.handle_output(output.status, &output.stdout, &output.stderr),
                Err(failure) => task.handle_failure(failure),
            },
            VpnAction::ReadFile(path) => task.handle_file(
                tokio::fs::read(&path)
                    .await
                    .ok()
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
            ),
            VpnAction::EnsureService(spec) => task.handle_service(services.ensure(&spec)),
            VpnAction::ServiceStatus(spec) => task.handle_service(services.status(&spec)),
        }
    }
    task.into_result()
}

/// Run `spec` to its end, or fail to.
async fn run(spec: &CommandSpec) -> Result<std::process::Output, CommandFailure> {
    let mut command = tokio::process::Command::new(&spec.program);
    command
        .args(&spec.args)
        .envs(spec.env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let output = match spec.timeout {
        Some(limit) => match tokio::time::timeout(limit, command.output()).await {
            Ok(output) => output,
            // Dropping the future kills the child.
            Err(_) => return Err(CommandFailure::TimedOut),
        },
        None => command.output().await,
    };
    output.map_err(|e| CommandFailure::spawn(&e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::time::Duration;

    use libhardline_vpn::{Vpn, VpnAddress};

    /// A stand-in CLI named `name`, a shell script in `dir`: never the
    /// real one.
    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn tailscale(program: PathBuf, timeout: Duration) -> Vpn {
        Vpn::builder()
            .service_prefix("dev.example.vpn")
            .tailscale(Some(program))
            .timeout(timeout)
            .build()
            .unwrap()
    }

    /// Answers with `state` and records each call.
    struct FakeServices {
        state: ServiceState,
        calls: Mutex<Vec<(&'static str, String)>>,
    }

    impl FakeServices {
        fn new(state: ServiceState) -> Self {
            FakeServices {
                state,
                calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<(&'static str, String)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl ServiceDriver for FakeServices {
        fn ensure(&self, spec: &ServiceSpec) -> Result<ServiceState, String> {
            self.calls.lock().unwrap().push(("ensure", spec.id.clone()));
            Ok(self.state.clone())
        }

        fn status(&self, spec: &ServiceSpec) -> Result<ServiceState, String> {
            self.calls.lock().unwrap().push(("status", spec.id.clone()));
            Ok(self.state.clone())
        }
    }

    #[tokio::test]
    async fn tailscale_through_a_stand_in_cli() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("args");
        let body = format!(
            r#"echo "$@" >> '{log}'
case "$1 $2" in
  "status --json") echo '{{"BackendState":"Running","Self":{{"DNSName":"mini.example.test."}}}}' ;;
  "serve status") echo '{{}}' ;;
  "serve --bg") echo 'Serve is not enabled on your tailnet.' >&2; exit 1 ;;
esac"#,
            log = log.display()
        );
        let vpn = tailscale(
            script(dir.path(), "tailscale", &body),
            Duration::from_secs(10),
        );
        assert!(drive(vpn.running(7347), &NoServices).await.unwrap());
        assert_eq!(
            drive(vpn.address(7347), &NoServices).await.unwrap(),
            Some(VpnAddress {
                host: "mini.example.test".into(),
                port: 7347
            })
        );
        assert!(!drive(vpn.forwards(7347), &NoServices).await.unwrap());
        let err = drive(vpn.forward(7347), &NoServices).await.unwrap_err();
        assert_eq!(err.message, "Serve is not enabled on your tailnet.");
        let args = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            args.lines().collect::<Vec<_>>(),
            [
                "status --json",
                "status --json",
                "serve status --json",
                "serve --bg --tcp 7347 tcp://127.0.0.1:7347"
            ]
        );
    }

    #[tokio::test]
    async fn a_command_past_its_timeout_is_killed() {
        let dir = tempfile::tempdir().unwrap();
        let vpn = tailscale(
            script(dir.path(), "tailscale", "sleep 5"),
            Duration::from_millis(200),
        );
        let started = std::time::Instant::now();
        let err = drive(vpn.running(7347), &NoServices).await.unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(4));
        assert_eq!(err.command, "tailscale status --json");
        assert!(err.message.contains("did not finish"), "{err}");
    }

    #[tokio::test]
    async fn a_missing_program_is_not_installed() {
        let vpn = tailscale(
            "/nonexistent/hltest/tailscale".into(),
            Duration::from_secs(10),
        );
        assert!(!drive(vpn.running(7347), &NoServices).await.unwrap());
        assert_eq!(drive(vpn.address(7347), &NoServices).await.unwrap(), None);
        assert!(drive(vpn.forward(7347), &NoServices).await.is_err());
    }

    #[tokio::test]
    async fn a_missing_program_fails_to_spawn() {
        let spec = CommandSpec {
            program: "/nonexistent/hltest/tool".into(),
            args: Vec::new(),
            env: Vec::new(),
            timeout: None,
        };
        match run(&spec).await {
            Err(CommandFailure::Spawn { kind, .. }) => {
                assert_eq!(kind, std::io::ErrorKind::NotFound)
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn the_environment_and_arguments_are_passed() {
        let dir = tempfile::tempdir().unwrap();
        let spec = CommandSpec {
            program: script(
                dir.path(),
                "tool",
                r#"echo "$HLTEST_VAR $1"; echo oops >&2"#,
            ),
            args: vec!["a b".into()],
            env: vec![("HLTEST_VAR".into(), "set".into())],
            timeout: Some(Duration::from_secs(10)),
        };
        let output = run(&spec).await.unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"set a b\n");
        assert_eq!(output.stderr, b"oops\n");
    }

    fn bitmot(dir: &Path, program: PathBuf) -> Vpn {
        Vpn::builder()
            .service_prefix("dev.example.vpn")
            .label("hltest")
            .state_dir(dir.join("state"))
            .home(dir)
            .program(program)
            .bitmot("edge.example.test")
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn bitmot_reads_its_log_and_asks_the_service_driver() {
        let dir = tempfile::tempdir().unwrap();
        let program = script(
            dir.path(),
            "bitmot",
            r#"echo '[{"protocol":"tcp","portFirst":443,"portLast":443,"label":"hltest"}]'"#,
        );
        let vpn = bitmot(dir.path(), program);
        let services = FakeServices::new(ServiceState::Running { pid: Some(42) });

        // The log is missing: the file reads as `None`.
        let err = drive(vpn.address(7347), &services).await.unwrap_err();
        assert_eq!(
            err.message,
            "the Bitmot relay has not announced its public host yet"
        );

        // The log is there.
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(
            state.join("vpn.bitmot.log"),
            "relay: edge node 'edge.example.test' is live on host.example.test\n",
        )
        .unwrap();
        assert_eq!(
            drive(vpn.address(7347), &services).await.unwrap(),
            Some(VpnAddress {
                host: "host.example.test".into(),
                port: 443
            })
        );

        assert!(drive(vpn.forwards(7347), &services).await.unwrap());
        drive(vpn.forward(7347), &services).await.unwrap();
        let job = "dev.example.vpn.bitmot".to_string();
        assert_eq!(
            services.calls(),
            [
                ("status", job.clone()),
                ("status", job.clone()),
                ("status", job.clone()),
                ("ensure", job),
            ]
        );
    }

    #[tokio::test]
    async fn without_a_service_backend_bitmot_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let vpn = bitmot(dir.path(), script(dir.path(), "bitmot", "echo '[]'"));
        let err = drive(vpn.running(7347), &NoServices).await.unwrap_err();
        assert_eq!(err.message, "no user-service backend");
    }
}
