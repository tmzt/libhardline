//! The VPN the link is reached through: the address, the error, the
//! choice, and [`Vpn`] with its builder.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(feature = "vpn-tailscale")]
use std::time::Duration;

#[cfg(feature = "vpn-bitmot")]
use crate::bitmot;
use crate::fake;
#[cfg(feature = "vpn-tailscale")]
use crate::tailscale;
use crate::task::Task;

/// The start of every provider's id: `dev.tmzt.hardline.vpn.<provider>`.
pub const PROVIDER_ID_PREFIX: &str = "dev.tmzt.hardline.vpn";

/// This machine's address on a VPN: a name or an IP, and a port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnAddress {
    /// A DNS name or an IP address.
    pub host: String,
    /// The port.
    pub port: u16,
}

impl fmt::Display for VpnAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// A VPN command that failed: the command and what it said on stderr
/// (or why it did not finish), never secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnError {
    /// The command, as it would be typed.
    pub command: String,
    /// What went wrong.
    pub message: String,
}

impl fmt::Display for VpnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "`{}`: {}", self.command, self.message)
    }
}

impl std::error::Error for VpnError {}

/// Which VPN the link is reached through (decision 3), as an app reads it
/// from a flag or its configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnChoice {
    #[cfg(feature = "vpn-tailscale")]
    /// The default when Tailscale is built.
    Tailscale,
    #[cfg(feature = "vpn-bitmot")]
    /// Bitmot's persistent raw-TCP edge relay.
    Bitmot,
    /// No VPN: nothing is run or read for one.
    None,
}

impl Default for VpnChoice {
    #[cfg(feature = "vpn-tailscale")]
    fn default() -> Self {
        Self::Tailscale
    }

    #[cfg(all(not(feature = "vpn-tailscale"), feature = "vpn-bitmot"))]
    fn default() -> Self {
        Self::None
    }

    #[cfg(all(not(feature = "vpn-tailscale"), not(feature = "vpn-bitmot")))]
    fn default() -> Self {
        Self::None
    }
}

impl VpnChoice {
    /// `tailscale`, `bitmot` or `none`, any case; `what` names where it
    /// came from in errors.
    pub fn parse(name: &str, what: &str) -> Result<VpnChoice, String> {
        match name.trim().to_ascii_lowercase().as_str() {
            #[cfg(feature = "vpn-tailscale")]
            "tailscale" => Ok(VpnChoice::Tailscale),
            #[cfg(not(feature = "vpn-tailscale"))]
            "tailscale" => Err(format!(
                "{what} requests tailscale, but it is not built; enable Cargo feature vpn-tailscale"
            )),
            #[cfg(feature = "vpn-bitmot")]
            "bitmot" => Ok(VpnChoice::Bitmot),
            #[cfg(not(feature = "vpn-bitmot"))]
            "bitmot" => Err(format!(
                "{what} requests bitmot, but it is not built; enable Cargo feature vpn-bitmot"
            )),
            "none" => Ok(VpnChoice::None),
            _ => Err(format!(
                "{what} '{name}' is not known; use tailscale, bitmot, or none"
            )),
        }
    }

    /// The choice from a flag, else from the configuration, else the
    /// default; `flag_name` and `config_name` name them in errors.
    pub fn choose(
        flag: Option<&str>,
        flag_name: &str,
        config: Option<&str>,
        config_name: &str,
    ) -> Result<VpnChoice, String> {
        if let Some(flag) = flag {
            return VpnChoice::parse(flag, flag_name);
        }
        match config {
            Some(config) => VpnChoice::parse(config, config_name),
            None => Ok(VpnChoice::default()),
        }
    }
}

/// Why [`VpnBuilder::build`] refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    /// No service prefix was set.
    NoServicePrefix,
    /// The service prefix is not 3 to 64 characters of `[a-z0-9.-]` with at
    /// least two dots and no empty part.
    BadServicePrefix(String),
    /// No provider was chosen.
    NoProvider,
    /// The provider needs this setting, which was not given.
    Missing(&'static str),
    /// The edge label is not 1 to 64 characters of `[a-z0-9._-]`.
    BadLabel(String),
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildError::NoServicePrefix => {
                write!(f, "a VPN needs a service prefix, such as dev.example.vpn")
            }
            BuildError::BadServicePrefix(p) => write!(
                f,
                "service prefix '{p}' is not a reverse-DNS name of 3 to 64 characters of [a-z0-9.-] with at least two dots"
            ),
            BuildError::NoProvider => write!(f, "no VPN provider was chosen"),
            BuildError::Missing(what) => write!(f, "the VPN provider needs {what}"),
            BuildError::BadLabel(l) => write!(
                f,
                "edge label '{l}' is not 1 to 64 characters of [a-z0-9._-]"
            ),
        }
    }
}

impl std::error::Error for BuildError {}

/// Whether `prefix` is a service prefix: a reverse-DNS name of 3 to 64
/// characters of `[a-z0-9.-]`, with at least two dots and no empty part.
pub fn valid_service_prefix(prefix: &str) -> bool {
    (3..=64).contains(&prefix.len())
        && prefix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        && prefix.matches('.').count() >= 2
        && prefix.split('.').all(|part| !part.is_empty())
}

fn valid_label(label: &str) -> bool {
    (1..=64).contains(&label.len())
        && label.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

#[derive(Debug, Clone)]
enum Chosen {
    #[cfg(feature = "vpn-tailscale")]
    Tailscale(Option<PathBuf>),
    #[cfg(feature = "vpn-bitmot")]
    Bitmot(String),
    Fake(Arc<fake::FakeVpn>),
}

/// Configures a [`Vpn`]. It only configures: nothing is run or read.
#[derive(Debug, Clone, Default)]
pub struct VpnBuilder {
    service_prefix: Option<String>,
    label: Option<String>,
    state_dir: Option<PathBuf>,
    home: Option<PathBuf>,
    program: Option<PathBuf>,
    public_port: Option<u16>,
    #[cfg(feature = "vpn-tailscale")]
    timeout: Option<Duration>,
    chosen: Option<Chosen>,
}

impl VpnBuilder {
    /// Required: the reverse-DNS prefix of the tunnel's job id,
    /// `<prefix>.<provider>`, such as `dev.example.vpn`.
    pub fn service_prefix(mut self, prefix: &str) -> Self {
        self.service_prefix = Some(prefix.to_string());
        self
    }

    /// The edge forward's label; required for Bitmot. There is no default:
    /// pass the app's URL scheme.
    pub fn label(mut self, label: &str) -> Self {
        self.label = Some(label.to_string());
        self
    }

    /// The directory for the relay's log and state; required for Bitmot.
    pub fn state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(dir.into());
        self
    }

    /// The user's home directory: the relay's working directory and
    /// `HOME`, and where its executable is unless [`program`](Self::program)
    /// is set; required for Bitmot.
    pub fn home(mut self, home: impl Into<PathBuf>) -> Self {
        self.home = Some(home.into());
        self
    }

    /// Bitmot's executable, instead of `<home>/.local/bin/bitmot`.
    pub fn program(mut self, program: impl Into<PathBuf>) -> Self {
        self.program = Some(program.into());
        self
    }

    /// Bitmot's public TCP port; 443 unless set.
    pub fn public_port(mut self, port: u16) -> Self {
        self.public_port = Some(port);
        self
    }

    /// Each Tailscale command's timeout; [`tailscale::TIMEOUT`] unless set.
    #[cfg(feature = "vpn-tailscale")]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Tailscale, through the CLI at `program` (the driver finds it, from
    /// [`tailscale::candidates`]); `None` when it is not installed.
    #[cfg(feature = "vpn-tailscale")]
    pub fn tailscale(mut self, program: Option<PathBuf>) -> Self {
        self.chosen = Some(Chosen::Tailscale(program));
        self
    }

    /// Bitmot's relay to the edge node `endpoint`.
    #[cfg(feature = "vpn-bitmot")]
    pub fn bitmot(mut self, endpoint: &str) -> Self {
        self.chosen = Some(Chosen::Bitmot(endpoint.to_string()));
        self
    }

    /// The fake, for tests.
    pub fn fake(mut self, fake: Arc<fake::FakeVpn>) -> Self {
        self.chosen = Some(Chosen::Fake(fake));
        self
    }

    /// The [`Vpn`], or why not.
    pub fn build(self) -> Result<Vpn, BuildError> {
        let prefix = self.service_prefix.ok_or(BuildError::NoServicePrefix)?;
        if !valid_service_prefix(&prefix) {
            return Err(BuildError::BadServicePrefix(prefix));
        }
        if let Some(label) = &self.label
            && !valid_label(label)
        {
            return Err(BuildError::BadLabel(label.clone()));
        }
        let provider = match self.chosen.ok_or(BuildError::NoProvider)? {
            #[cfg(feature = "vpn-tailscale")]
            Chosen::Tailscale(program) => Provider::Tailscale(tailscale::Tailscale::new(
                program,
                self.timeout.unwrap_or(tailscale::TIMEOUT),
            )),
            #[cfg(feature = "vpn-bitmot")]
            Chosen::Bitmot(endpoint) => {
                let endpoint = endpoint.trim().to_string();
                if endpoint.is_empty() {
                    return Err(BuildError::Missing("an edge-node endpoint"));
                }
                let label = self.label.ok_or(BuildError::Missing("an edge label"))?;
                let state_dir = self
                    .state_dir
                    .ok_or(BuildError::Missing("a state directory"))?;
                let home = self.home.ok_or(BuildError::Missing("a home directory"))?;
                let executable = self
                    .program
                    .unwrap_or_else(|| home.join(bitmot::EXECUTABLE_IN_HOME));
                Provider::Bitmot(bitmot::Bitmot {
                    endpoint,
                    executable,
                    home,
                    state_dir,
                    label,
                    job_id: format!("{prefix}.bitmot"),
                    public_port: self.public_port.unwrap_or(bitmot::PUBLIC_PORT),
                })
            }
            Chosen::Fake(fake) => Provider::Fake(fake),
        };
        Ok(Vpn {
            service_prefix: prefix,
            provider,
        })
    }
}

#[derive(Debug, Clone)]
enum Provider {
    #[cfg(feature = "vpn-tailscale")]
    Tailscale(tailscale::Tailscale),
    #[cfg(feature = "vpn-bitmot")]
    Bitmot(bitmot::Bitmot),
    Fake(Arc<fake::FakeVpn>),
}

/// A VPN that can forward a port on this machine's VPN address to
/// `127.0.0.1:<port>`. Every operation is a [`Task`] for the caller to
/// drive.
#[derive(Debug, Clone)]
pub struct Vpn {
    service_prefix: String,
    provider: Provider,
}

impl Vpn {
    /// A builder with nothing set.
    pub fn builder() -> VpnBuilder {
        VpnBuilder::default()
    }

    /// Its name in logs and in choices, e.g. `tailscale`.
    pub fn name(&self) -> &'static str {
        match &self.provider {
            #[cfg(feature = "vpn-tailscale")]
            Provider::Tailscale(_) => "tailscale",
            #[cfg(feature = "vpn-bitmot")]
            Provider::Bitmot(_) => "bitmot",
            Provider::Fake(_) => "fake",
        }
    }

    /// The provider's own id, fixed by the library:
    /// `dev.tmzt.hardline.vpn.<provider>`.
    pub fn id(&self) -> &'static str {
        match &self.provider {
            #[cfg(feature = "vpn-tailscale")]
            Provider::Tailscale(_) => "dev.tmzt.hardline.vpn.tailscale",
            #[cfg(feature = "vpn-bitmot")]
            Provider::Bitmot(_) => "dev.tmzt.hardline.vpn.bitmot",
            Provider::Fake(_) => "dev.tmzt.hardline.vpn.fake",
        }
    }

    /// The app's service prefix.
    pub fn service_prefix(&self) -> &str {
        &self.service_prefix
    }

    /// The tunnel's job id: `<service prefix>.<provider>`.
    pub fn job_id(&self) -> String {
        format!("{}.{}", self.service_prefix, self.name())
    }

    /// Whether the VPN is installed and up on this machine. `port` is the
    /// link's local port (Bitmot's service specification carries it).
    pub fn running(&self, port: u16) -> Task<bool> {
        match &self.provider {
            #[cfg(feature = "vpn-tailscale")]
            Provider::Tailscale(t) => {
                let _ = port;
                t.running()
            }
            #[cfg(feature = "vpn-bitmot")]
            Provider::Bitmot(b) => b.running(port),
            Provider::Fake(f) => {
                let _ = port;
                f.running()
            }
        }
    }

    /// This machine's address on the VPN for `port`, once forwarded.
    pub fn address(&self, port: u16) -> Task<Option<VpnAddress>> {
        match &self.provider {
            #[cfg(feature = "vpn-tailscale")]
            Provider::Tailscale(t) => t.address(port),
            #[cfg(feature = "vpn-bitmot")]
            Provider::Bitmot(b) => b.address(port),
            Provider::Fake(f) => f.address(port),
        }
    }

    /// Whether the VPN already sends its port to `127.0.0.1:<port>`.
    pub fn forwards(&self, port: u16) -> Task<bool> {
        match &self.provider {
            #[cfg(feature = "vpn-tailscale")]
            Provider::Tailscale(t) => t.forwards(port),
            #[cfg(feature = "vpn-bitmot")]
            Provider::Bitmot(b) => b.forwards(port),
            Provider::Fake(f) => f.forwards(port),
        }
    }

    /// Make it do so.
    pub fn forward(&self, port: u16) -> Task<()> {
        match &self.provider {
            #[cfg(feature = "vpn-tailscale")]
            Provider::Tailscale(t) => t.forward(port),
            #[cfg(feature = "vpn-bitmot")]
            Provider::Bitmot(b) => b.forward(port),
            Provider::Fake(f) => f.forward(port),
        }
    }

    /// The command [`Vpn::forward`] runs, to print for running by hand.
    pub fn forward_command(&self, port: u16) -> String {
        match &self.provider {
            #[cfg(feature = "vpn-tailscale")]
            Provider::Tailscale(t) => t.forward_command(port),
            #[cfg(feature = "vpn-bitmot")]
            Provider::Bitmot(b) => b.forward_command(port),
            Provider::Fake(f) => f.forward_command(port),
        }
    }

    /// The Tailscale provider, if it is this.
    #[cfg(feature = "vpn-tailscale")]
    pub fn tailscale(&self) -> Option<&tailscale::Tailscale> {
        match &self.provider {
            Provider::Tailscale(t) => Some(t),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// The Bitmot provider, if it is this: its service specification and
    /// [`ensure_public_forward`](bitmot::Bitmot::ensure_public_forward).
    #[cfg(feature = "vpn-bitmot")]
    pub fn bitmot(&self) -> Option<&bitmot::Bitmot> {
        match &self.provider {
            Provider::Bitmot(b) => Some(b),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// The fake, if it is this.
    pub fn fake(&self) -> Option<&Arc<fake::FakeVpn>> {
        match &self.provider {
            Provider::Fake(f) => Some(f),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "vpn-tailscale")]
    use crate::VpnAction;

    fn choose(flag: Option<&str>, config: Option<&str>) -> Result<VpnChoice, String> {
        VpnChoice::choose(flag, "--vpn", config, "[link] vpn =")
    }

    #[cfg(feature = "vpn-tailscale")]
    #[test]
    fn the_flag_wins_then_the_config_then_tailscale() {
        assert_eq!(choose(None, None), Ok(VpnChoice::Tailscale));
        assert_eq!(choose(None, Some("none")), Ok(VpnChoice::None));
        assert_eq!(
            choose(Some("tailscale"), Some("none")),
            Ok(VpnChoice::Tailscale)
        );
        assert_eq!(choose(Some("None"), Some("tailscale")), Ok(VpnChoice::None));
        let err = choose(Some("wireguard"), None).unwrap_err();
        assert!(err.contains("not known"), "{err}");
        let err = choose(None, Some("zt")).unwrap_err();
        assert!(err.starts_with("[link] vpn = 'zt'"), "{err}");
    }

    #[cfg(not(feature = "vpn-tailscale"))]
    #[test]
    fn no_provider_defaults_to_none_and_names_missing_feature() {
        assert_eq!(choose(None, None), Ok(VpnChoice::None));
        let err = choose(Some("tailscale"), None).unwrap_err();
        assert!(err.contains("vpn-tailscale"), "{err}");
    }

    #[test]
    fn addresses_print_with_brackets_for_ipv6() {
        let a = VpnAddress {
            host: "mini.ts.net".into(),
            port: 7347,
        };
        assert_eq!(a.to_string(), "mini.ts.net:7347");
        let a = VpnAddress {
            host: "fd7a::1".into(),
            port: 7347,
        };
        assert_eq!(a.to_string(), "[fd7a::1]:7347");
    }

    fn fake(prefix: &str) -> (Arc<fake::FakeVpn>, Vpn) {
        let fake = Arc::new(fake::FakeVpn::running_as("mini.example.test"));
        let vpn = Vpn::builder()
            .service_prefix(prefix)
            .fake(fake.clone())
            .build()
            .unwrap();
        (fake, vpn)
    }

    #[test]
    fn a_vpn_without_a_service_prefix_is_refused() {
        let no_prefix = Vpn::builder()
            .fake(Arc::new(fake::FakeVpn::stopped()))
            .build()
            .unwrap_err();
        assert_eq!(no_prefix, BuildError::NoServicePrefix);
        for bad in [
            "",
            "a.b",
            "dev.example",
            "Dev.example.vpn",
            "dev.example.vpn_",
            "dev..vpn",
            ".dev.example",
            "dev.example.",
            "dev example.vpn.x",
            &format!("dev.example.{}", "a".repeat(53)),
        ] {
            let err = Vpn::builder()
                .service_prefix(bad)
                .fake(Arc::new(fake::FakeVpn::stopped()))
                .build()
                .unwrap_err();
            assert_eq!(err, BuildError::BadServicePrefix(bad.to_string()), "{bad}");
            assert!(!valid_service_prefix(bad), "{bad}");
        }
        for good in [
            "dev.flankr.vpn",
            "a.b.c",
            "test.example-1.vpn",
            &format!("dev.example.{}", "a".repeat(52)),
        ] {
            assert!(valid_service_prefix(good), "{good}");
        }
        assert_eq!(
            Vpn::builder()
                .service_prefix("dev.example.vpn")
                .build()
                .unwrap_err(),
            BuildError::NoProvider
        );
        assert!(
            BuildError::NoServicePrefix
                .to_string()
                .contains("service prefix")
        );
    }

    #[test]
    fn a_bad_label_is_refused() {
        let err = Vpn::builder()
            .service_prefix("dev.example.vpn")
            .label("Has Space")
            .fake(Arc::new(fake::FakeVpn::stopped()))
            .build()
            .unwrap_err();
        assert_eq!(err, BuildError::BadLabel("Has Space".into()));
    }

    #[test]
    fn ids_are_fixed_and_job_ids_follow_the_prefix() {
        let (_, vpn) = fake("test.example.vpn");
        assert_eq!(vpn.name(), "fake");
        assert_eq!(vpn.id(), "dev.tmzt.hardline.vpn.fake");
        assert!(vpn.id().starts_with(PROVIDER_ID_PREFIX));
        assert_eq!(vpn.job_id(), "test.example.vpn.fake");
        assert_eq!(vpn.service_prefix(), "test.example.vpn");
        assert_eq!(vpn.forward_command(7347), "fake forward 7347");
    }

    #[test]
    fn two_prefixes_set_up_fake_tunnels_side_by_side() {
        use fake::FakeCall;
        let (fake_a, a) = fake("dev.one.vpn");
        let (fake_b, b) = fake("dev.two.vpn");
        assert_ne!(a.job_id(), b.job_id());
        // Set up a's tunnel as a link does: running, address, forwards,
        // forward.
        assert!(a.running(7347).into_result().unwrap());
        assert_eq!(
            a.address(7347).into_result().unwrap(),
            Some(VpnAddress {
                host: "mini.example.test".into(),
                port: 7347
            })
        );
        assert!(!a.forwards(7347).into_result().unwrap());
        a.forward(7347).into_result().unwrap();
        assert!(a.forwards(7347).into_result().unwrap());
        // b saw none of it, and its own port is its own.
        assert!(fake_b.calls().is_empty());
        assert!(!b.forwards(7347).into_result().unwrap());
        b.forward(7400).into_result().unwrap();
        assert!(b.forwards(7400).into_result().unwrap());
        assert!(!b.forwards(7347).into_result().unwrap());
        assert!(!a.forwards(7400).into_result().unwrap());
        assert_eq!(fake_a.forward_calls(), 1);
        assert_eq!(fake_b.forward_calls(), 1);
        assert_eq!(
            fake_a.calls(),
            [
                FakeCall::Running,
                FakeCall::Address(7347),
                FakeCall::Forwards(7347),
                FakeCall::Forward(7347),
                FakeCall::Forwards(7347),
                FakeCall::Forwards(7400),
            ]
        );
        // The fake's tasks ask the driver for nothing.
        assert!(a.forward(7347).is_done());
        assert!(a.fake().is_some());
    }

    #[cfg(feature = "vpn-bitmot")]
    #[test]
    fn two_prefixes_give_two_bitmot_relays_that_do_not_touch() {
        let relay = |prefix: &str, label: &str, state: &str| {
            Vpn::builder()
                .service_prefix(prefix)
                .label(label)
                .home("/home/t")
                .state_dir(state)
                .bitmot("edge.example.test")
                .build()
                .unwrap()
        };
        let a = relay("dev.one.vpn", "one", "/home/t/.local/state/one");
        let b = relay("dev.two.vpn", "two", "/home/t/.local/state/two");
        let (sa, sb) = (
            a.bitmot().unwrap().service_spec(7347),
            b.bitmot().unwrap().service_spec(7400),
        );
        assert_eq!(sa.id, "dev.one.vpn.bitmot");
        assert_eq!(sb.id, "dev.two.vpn.bitmot");
        assert_eq!(a.job_id(), sa.id);
        assert_ne!(sa.stdout, sb.stdout);
        assert_eq!(a.id(), b.id());
    }

    #[cfg(feature = "vpn-bitmot")]
    #[test]
    fn bitmot_needs_its_settings() {
        let full = || {
            Vpn::builder()
                .service_prefix("dev.example.vpn")
                .label("hltest")
                .home("/home/t")
                .state_dir("/home/t/state")
        };
        assert!(full().bitmot("edge.example.test").build().is_ok());
        let missing = |b: VpnBuilder| b.bitmot("edge.example.test").build().unwrap_err();
        let base = || Vpn::builder().service_prefix("dev.example.vpn");
        assert_eq!(
            missing(base().home("/h").state_dir("/s")),
            BuildError::Missing("an edge label")
        );
        assert_eq!(
            missing(base().label("x").home("/h")),
            BuildError::Missing("a state directory")
        );
        assert_eq!(
            missing(base().label("x").state_dir("/s")),
            BuildError::Missing("a home directory")
        );
        assert_eq!(
            full().bitmot("  ").build().unwrap_err(),
            BuildError::Missing("an edge-node endpoint")
        );
    }

    #[cfg(feature = "vpn-tailscale")]
    #[test]
    fn tailscale_needs_only_the_prefix() {
        let vpn = Vpn::builder()
            .service_prefix("dev.example.vpn")
            .tailscale(Some("/opt/homebrew/bin/tailscale".into()))
            .build()
            .unwrap();
        assert_eq!(vpn.id(), "dev.tmzt.hardline.vpn.tailscale");
        assert_eq!(vpn.job_id(), "dev.example.vpn.tailscale");
        let ts = vpn.tailscale().unwrap();
        assert_eq!(ts.timeout(), tailscale::TIMEOUT);
        match vpn.forward(7347).action() {
            Some(VpnAction::Run(spec)) => {
                assert_eq!(spec.program, PathBuf::from("/opt/homebrew/bin/tailscale"))
            }
            other => panic!("{other:?}"),
        }
    }
}
