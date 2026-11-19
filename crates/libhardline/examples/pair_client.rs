//! A pairing client: pairs with the server of a pairing link, showing the
//! six words to compare with the server's, keeps it as its remote, then
//! reconnects and exchanges one message on protocol 0 (and, with the
//! feature `jsonrpc`, one JSON-RPC request). Without a link it reconnects
//! to the remote it paired with before.
//!
//! ```text
//! cargo run -p libhardline --example pair_client --features server,tokio,files -- \
//!     --scheme hltest --state /tmp/hltest-state [--name my-device] ['hltest://…/pair#…']
//! ```

mod common;

use common::{Args, Error, active_remote, exchange, open_client, pair_client};

#[tokio::main]
async fn main() -> Result<(), Error> {
    let args = Args::parse(std::env::args().skip(1))?;
    let (client, store) = open_client(&args.scheme, &args.state, &args.name)?;
    let remote = match &args.url {
        Some(url) => {
            let remote = pair_client(&client, &store, url, |words| {
                println!("Words: {}", words.join(" "));
                println!("Waiting for the server's owner to compare them…");
            })
            .await?;
            println!("Paired with '{}'.", remote.name);
            remote
        }
        None => active_remote(&store)?,
    };
    let answers = exchange(&client, &remote, "hello from the example client").await?;
    println!(
        "The server answered: {}",
        String::from_utf8_lossy(&answers.echo)
    );
    if let Some(result) = answers.rpc {
        println!("The JSON-RPC result: {result}");
    }
    Ok(())
}
