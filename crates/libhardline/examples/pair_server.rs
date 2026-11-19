//! A pairing server: prints a pairing link and, when a device asks, the
//! six words to compare with the device's; asks whether to pair it (or
//! pairs it at once with `--yes`), then serves one link from it, answering
//! each message, and exits when the device closes.
//!
//! ```text
//! cargo run -p libhardline --example pair_server --features server,tokio,files -- \
//!     --scheme hltest --state /tmp/hltest-state [--yes] [--listen 127.0.0.1:7347] [--timeout 120]
//! ```
//!
//! Then run `pair_client` with the link it prints.

mod common;

use std::io::Write;

use common::{Args, Error, answer, next_request, serve_one, start_server};

#[tokio::main]
async fn main() -> Result<(), Error> {
    let args = Args::parse(std::env::args().skip(1))?;
    let (mut listener, run) =
        start_server(&args.scheme, &args.state, args.listen, args.timeout).await?;
    println!("Listening on {}", listener.local_addr());
    println!("Pair with: {}", run.url()?);

    let request = next_request(&run).await?;
    println!("'{}' asks to pair.", request.device);
    println!("Words: {}", request.words.join(" "));
    let yes = args.yes
        || ask(&format!(
            "Do the words match on '{}'? Pair it? [y/N] ",
            request.device
        ))
        .await?;
    match answer(&run, yes)? {
        Some(entry) => println!("Paired '{}'.", entry.name),
        None => {
            println!("Refused.");
            return Ok(());
        }
    }
    drop(run);

    let (name, answered) = serve_one(&mut listener).await?;
    println!("'{name}' closed the link after {answered} messages.");
    Ok(())
}

/// Asks `question` on stdin; whether the answer starts with `y`.
async fn ask(question: &str) -> Result<bool, Error> {
    print!("{question}");
    std::io::stdout().flush()?;
    let line = tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).map(|_| line)
    })
    .await??;
    Ok(line.trim_start().to_ascii_lowercase().starts_with('y'))
}
