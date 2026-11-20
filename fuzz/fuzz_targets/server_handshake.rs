#![no_main]
//! The server side fed arbitrary bytes from an unauthenticated peer, in
//! fuzzer-chosen splits, through Incoming::accept (link or pairing): no
//! panic, and once closed, input is refused as Closed.
use libfuzzer_sys::fuzz_target;
use libhardline_core::*;
use libhardline_proto::Profile;
use std::sync::OnceLock;

fn key() -> &'static StaticKeypair {
    static K: OnceLock<StaticKeypair> = OnceLock::new();
    K.get_or_init(|| generate_keypair().unwrap())
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, data)) = data.split_first() else {
        return;
    };
    let p = Profile::builder().url_scheme("hltest").build().unwrap();
    let Ok(mut inc) = Incoming::accept(&p, key().clone(), mode) else {
        return;
    };
    let (cuts, mut rest) = data.split_at(data.len().min(4));
    for &cut in cuts.iter().chain(std::iter::repeat(&255u8)) {
        if rest.is_empty() {
            break;
        }
        let n = (cut as usize + 1).min(rest.len());
        let (piece, tail) = rest.split_at(n);
        rest = tail;
        match &mut inc {
            Incoming::Link(c) => {
                let closed = c.is_closed();
                let r = c.handle_input(piece);
                if closed {
                    assert!(matches!(r, Err(LinkError::Closed)));
                }
                while c.poll_output().is_some() {}
                if c.peer().is_some() && !c.is_open() && !c.is_closed() {
                    let _ = c.authorize(true);
                }
                while c.poll_output().is_some() {}
            }
            Incoming::Pair(s) => {
                let _ = s.handle_input(piece);
                while s.poll_output().is_some() {}
            }
        }
    }
    if let Incoming::Link(c) = &mut inc {
        c.handle_eof();
        while c.poll_output().is_some() {}
    }
});
