//! `docs/WIRE.md` is every message's `LAYOUT`, rendered. Run with
//! `UPDATE=1` to rewrite it.

use std::path::Path;

#[test]
fn wire_md_matches_the_layouts() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/WIRE.md");
    let rendered = libhardline_proto::wire::markdown(libhardline_proto::LAYOUTS);
    if std::env::var_os("UPDATE").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &rendered).unwrap();
        return;
    }
    let on_disk = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        on_disk == rendered,
        "{} is out of date; run `UPDATE=1 cargo test -p libhardline-proto`",
        path.display()
    );
}
