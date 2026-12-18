//! Write a synthetic history only under a new directory in a disposable parent.
#[path = "../tests/support/recorded_case.rs"]
mod recorded_case;

fn main() {
    let mut args = std::env::args_os().skip(1);
    let parent = std::path::PathBuf::from(args.next().expect("missing disposable parent"));
    assert!(args.next().is_none());
    let root = parent.canonicalize().unwrap().join("recorded");
    std::fs::create_dir(&root).expect("expected a new directory");
    println!("{}", recorded_case::fixture(&root));
}
