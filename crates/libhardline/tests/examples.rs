//! The examples' flow in one process over loopback, under the scheme
//! `hltest`: the server offers, the client pairs (the owner says yes),
//! then reconnects and exchanges a message.

#[path = "../examples/common/mod.rs"]
mod common;

use std::time::Duration;

use common::{answer, exchange, next_request, open_client, pair_client, serve_one, start_server};

#[tokio::test]
async fn the_examples_pair_and_exchange_a_message_under_hltest() {
    let state = tempfile::tempdir().unwrap();
    let (mut listener, run) = start_server(
        "hltest",
        state.path(),
        "127.0.0.1:0".parse().unwrap(),
        Duration::from_secs(30),
    )
    .await
    .unwrap();
    let url = run.url().unwrap();
    assert!(url.starts_with("hltest://127.0.0.1:"));

    let dir = state.path().to_path_buf();
    let device = tokio::spawn(async move {
        let (client, store) = open_client("hltest", &dir, "example-device").unwrap();
        let mut shown = None;
        let remote = pair_client(&client, &store, &format!("Pair with: {url}"), |w| {
            shown = Some(*w)
        })
        .await
        .unwrap();
        let answers = exchange(&client, &remote, "hello").await.unwrap();
        (shown.unwrap(), answers)
    });

    let request = next_request(&run).await.unwrap();
    assert_eq!(request.device, "example-device");
    let entry = answer(&run, true).unwrap().unwrap();
    assert_eq!(entry.roles, vec!["example".to_string()]);
    drop(run);

    let (name, answered) = serve_one(&mut listener).await.unwrap();
    let (words, answers) = device.await.unwrap();
    assert_eq!(words, request.words);
    assert_eq!(name, "example-device");
    assert_eq!(answers.echo, b"hello");
    if cfg!(feature = "jsonrpc") {
        assert_eq!(answers.rpc.as_deref(), Some(r#"["hello"]"#));
        assert_eq!(answered, 2);
    } else {
        assert_eq!(answers.rpc, None);
        assert_eq!(answered, 1);
    }

    // The client's remote was kept: a second exchange needs no link.
    let dir = state.path().to_path_buf();
    let again = tokio::spawn(async move {
        let (client, store) = open_client("hltest", &dir, "example-device").unwrap();
        let remote = common::active_remote(&store).unwrap();
        exchange(&client, &remote, "again").await.unwrap()
    });
    let (_, _) = serve_one(&mut listener).await.unwrap();
    assert_eq!(again.await.unwrap().echo, b"again");
}
