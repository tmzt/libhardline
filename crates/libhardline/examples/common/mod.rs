//! What `pair_server` and `pair_client` share, as plain functions, so that
//! `tests/examples.rs` runs the same code in one process.
//!
//! The server keeps its key and authorized-keys file in `<state>/server`;
//! the client keeps its keys and remotes list in `<state>/client`.

// Each example uses only its own half.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use libhardline::files::{FileBlobStore, FileVault};
use libhardline::proto::{PairResult, Profile, WORD_COUNT};
use libhardline::server::{AddressPolicy, AuthEntry, OfferEnd, OfferEvent, Server, VpnOffer};
use libhardline::tokio::{
    Listener, PairAnswer, PairingRun, ThisMachine, connect, listen, request_pairing,
};
use libhardline::{Client, PastedLink, RemotesStore, ServerRecord, read_pairing, scan};

/// Any error, as the examples print it.
pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// The six pairing words.
pub type Words = [&'static str; WORD_COUNT];

/// The command line both examples read.
#[derive(Debug, Clone)]
pub struct Args {
    /// `--scheme`: the URL scheme of the pairing link. Required.
    pub scheme: String,
    /// `--state`: the directory the keys are kept in. Required.
    pub state: PathBuf,
    /// `--yes`: the server accepts a request without asking.
    pub yes: bool,
    /// `--listen`: the server's address; `127.0.0.1:0` unless given.
    pub listen: SocketAddr,
    /// `--timeout`: the seconds the pairing offer lasts; 120 unless given.
    pub timeout: Duration,
    /// `--name`: the client's device name; `example-device` unless given.
    pub name: String,
    /// The pairing URL (the client), if given.
    pub url: Option<String>,
}

impl Args {
    /// Reads `args` (without the program's name).
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Args, Error> {
        let mut scheme = None;
        let mut state = None;
        let mut parsed = Args {
            scheme: String::new(),
            state: PathBuf::new(),
            yes: false,
            listen: "127.0.0.1:0".parse()?,
            timeout: Duration::from_secs(120),
            name: "example-device".to_string(),
            url: None,
        };
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let mut value = || args.next().ok_or(format!("{arg} needs a value"));
            match arg.as_str() {
                "--scheme" => scheme = Some(value()?),
                "--state" => state = Some(PathBuf::from(value()?)),
                "--yes" => parsed.yes = true,
                "--listen" => parsed.listen = value()?.parse()?,
                "--timeout" => parsed.timeout = Duration::from_secs(value()?.parse()?),
                "--name" => parsed.name = value()?,
                flag if flag.starts_with("--") => return Err(format!("unknown flag {flag}").into()),
                _ if parsed.url.is_none() => parsed.url = Some(arg),
                _ => return Err(format!("unexpected argument {arg}").into()),
            }
        }
        parsed.scheme = scheme.ok_or("--scheme is required")?;
        parsed.state = state.ok_or("--state is required")?;
        Ok(parsed)
    }
}

/// The profile of the scheme `scheme`.
pub fn profile(scheme: &str) -> Result<Profile, Error> {
    Ok(Profile::builder().url_scheme(scheme).build()?)
}

// The server.

/// Builds the server, listens on `listen` and opens a pairing offer
/// lasting `timeout`, whose link carries the bound address.
pub async fn start_server(
    scheme: &str,
    state: &Path,
    listen_on: SocketAddr,
    timeout: Duration,
) -> Result<(Listener, PairingRun), Error> {
    let dir = state.join("server");
    let policy = if listen_on.ip().is_loopback() {
        AddressPolicy::LoopbackOnly
    } else {
        AddressPolicy::Discover
    };
    let server = Server::builder()
        .profile(profile(scheme)?)
        .key_file(dir.join("link.key"))
        .authorized_keys(dir.join("authorized.toml"))
        .auth_header("# Devices paired with the libhardline example server.\n")
        .addresses(policy)
        .build()?;
    let listener = listen(Arc::new(server), listen_on).await?;
    let server = listener.server();
    let bound = [listener.local_addr().to_string()];
    let addresses = server.offer_addresses(&bound, VpnOffer::None, &ThisMachine)?;
    let offer = server.offer_pairing(timeout, addresses, Instant::now())?;
    let run = listener.pair(offer);
    Ok((listener, run))
}

/// A pairing request the server holds.
#[derive(Debug, Clone)]
pub struct Request {
    /// The six words, which the device shows too.
    pub words: Words,
    /// The device's name.
    pub device: String,
}

/// Waits for the run's pairing request.
pub async fn next_request(run: &PairingRun) -> Result<Request, Error> {
    match run.next_event().await {
        Some(OfferEvent::Request { words, device, .. }) => Ok(Request { words, device }),
        Some(OfferEvent::Ended(OfferEnd::Expired)) => Err("the pairing offer expired".into()),
        Some(OfferEvent::Ended(end)) => Err(format!("the pairing ended: {end:?}").into()),
        None => Err("the pairing ended".into()),
    }
}

/// The owner's answer to the held request: with `yes`, the device's key is
/// added with the role `example`.
pub fn answer(run: &PairingRun, yes: bool) -> Result<Option<AuthEntry>, Error> {
    if yes {
        Ok(Some(run.accept(None, vec!["example".into()], true)?.entry))
    } else {
        run.deny()?;
        Ok(None)
    }
}

/// Serves one link: each message on protocol 0 is answered, a JSON-RPC
/// request (with the feature `jsonrpc`) with its parameters as the result,
/// anything else with its own bytes. Returns the peer's name and the
/// messages answered once the client closes.
pub async fn serve_one(listener: &mut Listener) -> Result<(String, usize), Error> {
    let (mut stream, entry, _first) = listener.accept().await?;
    let mut answered = 0;
    while let Ok((protocol, bytes)) = stream.recv().await {
        if protocol != 0 {
            continue;
        }
        stream.send_message(&reply(&bytes)).await?;
        answered += 1;
    }
    Ok((entry.name, answered))
}

#[cfg(feature = "jsonrpc")]
fn reply(bytes: &[u8]) -> Vec<u8> {
    use libhardline::jsonrpc::{Incoming, JsonRpc, Response};
    let rpc = JsonRpc::on(0);
    match rpc.decode(0, bytes) {
        Ok(Incoming::Request(request)) => rpc
            .encode(&Response::ok(request.id, request.params))
            .map(|(_, bytes)| bytes)
            .unwrap_or_default(),
        _ => bytes.to_vec(),
    }
}

#[cfg(not(feature = "jsonrpc"))]
fn reply(bytes: &[u8]) -> Vec<u8> {
    bytes.to_vec()
}

// The client.

/// The client and its remotes list in `<state>/client`.
pub fn open_client(
    scheme: &str,
    state: &Path,
    name: &str,
) -> Result<(Client, RemotesStore), Error> {
    let dir = state.join("client");
    let vault = Arc::new(FileVault::new(&dir));
    let blobs = Arc::new(FileBlobStore::new(&dir));
    let client = Client::builder()
        .profile(profile(scheme)?)
        .vault(vault.clone())
        .blobs(blobs.clone())
        .device_name(name)
        .connect_timeout(Duration::from_secs(10))
        .build()?;
    Ok((client, RemotesStore::new(vault, blobs)))
}

/// Pairs with the server of the pairing link in `text`: shows the words
/// with `show`, waits for the owner's answer, and keeps the remote as the
/// active one.
pub async fn pair_client(
    client: &Client,
    store: &RemotesStore,
    text: &str,
    show: impl FnOnce(&Words),
) -> Result<ServerRecord, Error> {
    let url = match read_pairing(client.profile(), text) {
        PastedLink::Found(url) => url,
        PastedLink::Damaged => return Err("the pairing link was cut short or altered".into()),
        PastedLink::None => return Err("no pairing link in that text".into()),
    };
    let pairing = scan::read(client.profile(), &url)?;
    let mut record = ServerRecord::new(
        pairing.server,
        pairing.payload.server_key,
        pairing.payload.addresses.clone(),
    );
    let device_key = store.generate(&record.key_name)?;
    let mut pending = match request_pairing(client, &pairing.payload, &device_key).await? {
        PairAnswer::Accepted(pending) => pending,
        PairAnswer::Refused(reason) => return Err(format!("refused: {reason:?}").into()),
    };
    show(&pending.words());
    let wait = Duration::from_secs(u64::from(pending.expires_in_secs()) + 5);
    match tokio::time::timeout(wait, pending.wait()).await {
        Ok(Ok(PairResult::Added)) => {}
        Ok(Ok(result)) => return Err(format!("not paired: {result:?}").into()),
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Err("no answer in time".into()),
    }
    record.paired_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs());
    let mut remotes = store.remotes()?;
    remotes.list.retain(|r| r.id != record.id);
    remotes.list.push(record.clone());
    remotes.active = Some(record.id);
    store.save_remotes(&remotes)?;
    Ok(record)
}

/// The active remote.
pub fn active_remote(store: &RemotesStore) -> Result<ServerRecord, Error> {
    store
        .remotes()?
        .active_record()
        .cloned()
        .ok_or_else(|| "not paired yet: give a pairing URL".into())
}

/// What [`exchange`] got back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exchanged {
    /// The server's answer to `text`.
    pub echo: Vec<u8>,
    /// The result of the JSON-RPC request (feature `jsonrpc`), as JSON.
    pub rpc: Option<String>,
}

/// Reconnects to `remote` and sends `text` on protocol 0, then (feature
/// `jsonrpc`) a JSON-RPC request `example.echo`; returns the answers.
pub async fn exchange(
    client: &Client,
    remote: &ServerRecord,
    text: &str,
) -> Result<Exchanged, Error> {
    let mut stream = connect(
        client,
        &remote.public_key,
        &remote.addresses,
        &remote.key_name,
        None,
    )
    .await?;
    stream.send_message(text.as_bytes()).await?;
    let echo = stream.recv_message().await?;
    let rpc = rpc_echo(&mut stream, text).await?;
    stream.close().await?;
    Ok(Exchanged { echo, rpc })
}

#[cfg(feature = "jsonrpc")]
async fn rpc_echo(
    stream: &mut libhardline::tokio::LinkStream<tokio::net::TcpStream>,
    text: &str,
) -> Result<Option<String>, Error> {
    use libhardline::jsonrpc::{Id, Incoming, JsonRpc, Request};
    let rpc = JsonRpc::on(0);
    let (protocol, bytes) = rpc.encode(&Request::new(Id::Number(1), "example.echo", [text]))?;
    stream.send(protocol, &bytes).await?;
    let (protocol, bytes) = stream.recv().await?;
    match rpc.decode(protocol, &bytes)? {
        Incoming::Response(response) => Ok(response.result.map(|r| r.to_string())),
        other => Err(format!("not a response: {other:?}").into()),
    }
}

#[cfg(not(feature = "jsonrpc"))]
async fn rpc_echo(
    _: &mut libhardline::tokio::LinkStream<tokio::net::TcpStream>,
    _: &str,
) -> Result<Option<String>, Error> {
    Ok(None)
}
