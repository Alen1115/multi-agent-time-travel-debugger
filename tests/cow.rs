use matd::cow::{clone_file, clone_tree, CloneOutcome};

#[test]
fn clone_file_content_matches_and_is_independent() {
    let base = std::env::temp_dir().join(format!("matd-cow-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let source = base.join("a.bin");
    let destination = base.join("b.bin");
    std::fs::write(&source, vec![7u8; 100_000]).unwrap();

    let outcome = clone_file(&source, &destination).unwrap();
    // Either outcome is acceptable depending on the filesystem;
    // the contract is identical content and independence.
    assert!(matches!(
        outcome,
        CloneOutcome::Reflinked | CloneOutcome::Copied
    ));
    assert_eq!(std::fs::read(&destination).unwrap(), vec![7u8; 100_000]);
    std::fs::write(&destination, b"changed").unwrap();
    assert_eq!(std::fs::read(&source).unwrap(), vec![7u8; 100_000]);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn clone_tree_clones_every_file_with_stats() {
    let base = std::env::temp_dir().join(format!("matd-cow-tree-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let workspace = base.join("ws");
    std::fs::create_dir_all(workspace.join("src/nested")).unwrap();
    std::fs::write(workspace.join("src/main.rs"), "fn main() {}").unwrap();
    std::fs::write(workspace.join("src/nested/lib.rs"), "pub fn x() {}").unwrap();
    std::fs::write(workspace.join("README.md"), "# hi").unwrap();

    let stats = clone_tree(&workspace, &base.join("clone")).unwrap();
    assert_eq!(stats.files, 3);
    assert_eq!(stats.reflinked_files + stats.copied_files, 3);
    assert_eq!(
        std::fs::read_to_string(base.join("clone/src/nested/lib.rs")).unwrap(),
        "pub fn x() {}"
    );
    if stats.copied_files == 0 {
        assert_eq!(stats.copied_bytes, 0, "all reflinked means no bytes copied");
    }
    let _ = std::fs::remove_dir_all(&base);
}
