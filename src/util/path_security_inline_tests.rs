use super::*;
use tempfile::TempDir;

#[test]
fn test_secure_path_creation() {
    let temp_dir = TempDir::new().unwrap();
    let secure_path = SecurePath::new(temp_dir.path()).unwrap();
    assert_eq!(
        secure_path.base_directory(),
        temp_dir.path().canonicalize().unwrap()
    );
}

#[test]
fn test_invalid_base_directory() {
    let result = SecurePath::new("/nonexistent/directory");
    assert!(result.is_err());
    match result.unwrap_err() {
        PathSecurityError::BaseDirectoryInaccessible { .. } => (),
        other => panic!("Expected BaseDirectoryInaccessible, got {:?}", other),
    }
}

#[test]
fn test_valid_path_validation() {
    let temp_dir = TempDir::new().unwrap();
    let secure_path = SecurePath::new(temp_dir.path()).unwrap();

    let validated = secure_path.validate_path("configs/app.toml").unwrap();
    let expected = temp_dir
        .path()
        .canonicalize()
        .unwrap()
        .join("configs/app.toml");
    assert_eq!(validated.as_path(), expected);
    assert_eq!(validated.original_path(), "configs/app.toml");
}

#[test]
fn test_path_traversal_attack() {
    let temp_dir = TempDir::new().unwrap();
    let secure_path = SecurePath::new(temp_dir.path()).unwrap();

    let result = secure_path.validate_path("../../etc/passwd");
    assert!(result.is_err());
    match result.unwrap_err() {
        PathSecurityError::OutsideAllowedBounds { .. } => (),
        other => panic!("Expected OutsideAllowedBounds, got {:?}", other),
    }
}

#[test]
fn test_empty_path() {
    let temp_dir = TempDir::new().unwrap();
    let secure_path = SecurePath::new(temp_dir.path()).unwrap();

    let result = secure_path.validate_path("");
    assert!(result.is_err());
    match result.unwrap_err() {
        PathSecurityError::InvalidPath { .. } => (),
        other => panic!("Expected InvalidPath, got {:?}", other),
    }
}

#[test]
fn test_null_byte_path() {
    let temp_dir = TempDir::new().unwrap();
    let secure_path = SecurePath::new(temp_dir.path()).unwrap();

    let result = secure_path.validate_path("file\0.txt");
    assert!(result.is_err());
    match result.unwrap_err() {
        PathSecurityError::InvalidPath { .. } => (),
        other => panic!("Expected InvalidPath, got {:?}", other),
    }
}

#[test]
fn test_secure_file_operations() {
    let temp_dir = TempDir::new().unwrap();
    let secure_path = SecurePath::new(temp_dir.path()).unwrap();

    // Test write and read
    let content = "Hello, secure world!";
    secure_path.write_string("test.txt", content).unwrap();
    let read_content = secure_path.read_to_string("test.txt").unwrap();
    assert_eq!(read_content, content);

    // Test bytes operations
    let bytes = b"Binary data";
    secure_path.write_bytes("binary.dat", bytes).unwrap();
    let read_bytes = secure_path.read_bytes("binary.dat").unwrap();
    assert_eq!(read_bytes, bytes);
}

#[test]
fn test_secure_copy_operation() {
    let temp_dir = TempDir::new().unwrap();
    let secure_path = SecurePath::new(temp_dir.path()).unwrap();

    // Create source file
    let content = "File to copy";
    secure_path.write_string("source.txt", content).unwrap();

    // Copy file
    let bytes_copied = secure_path
        .copy_file("source.txt", "destination.txt")
        .unwrap();
    assert!(bytes_copied > 0);

    // Verify copy
    let copied_content = secure_path.read_to_string("destination.txt").unwrap();
    assert_eq!(copied_content, content);
}

#[test]
fn test_directory_creation() {
    let temp_dir = TempDir::new().unwrap();
    let secure_path = SecurePath::new(temp_dir.path()).unwrap();

    // Writing to nested path should create directories
    secure_path
        .write_string("nested/dirs/file.txt", "content")
        .unwrap();

    // Verify the file was created
    let content = secure_path.read_to_string("nested/dirs/file.txt").unwrap();
    assert_eq!(content, "content");
}

#[cfg(unix)]
#[test]
fn write_preparation_revalidates_parent_after_creation() {
    let temp_dir = TempDir::new().unwrap();
    let outside_dir = TempDir::new().unwrap();
    let secure_path = SecurePath::new(temp_dir.path()).unwrap();
    let validated = secure_path.validate_path("staged/file.txt").unwrap();

    std::os::unix::fs::symlink(outside_dir.path(), temp_dir.path().join("staged")).unwrap();

    let error = secure_path
        .prepare_validated_write_path(&validated)
        .expect_err("parent symlink swap must be rejected");
    match error {
        PathSecurityError::OutsideAllowedBounds { path, allowed_base } => {
            // The reported path is canonical; the temp dir may sit behind
            // a symlinked mount point (macOS /var -> /private/var).
            let outside_canonical = outside_dir
                .path()
                .canonicalize()
                .unwrap_or_else(|_| outside_dir.path().to_path_buf());
            assert!(
                path.starts_with(&outside_canonical.display().to_string()),
                "{path} must start with {}",
                outside_canonical.display()
            );
            assert_eq!(
                allowed_base,
                secure_path.base_directory().display().to_string()
            );
        }
        other => panic!("Expected OutsideAllowedBounds, got {:?}", other),
    }
}

#[cfg(unix)]
#[test]
fn no_follow_write_rejects_final_symlink_swap() {
    let temp_dir = TempDir::new().unwrap();
    let outside_dir = TempDir::new().unwrap();
    let link_path = temp_dir.path().join("target.txt");
    let escaped_path = outside_dir.path().join("escaped.txt");
    std::os::unix::fs::symlink(&escaped_path, &link_path).unwrap();

    let error = write_all_no_follow(&link_path, b"blocked").expect_err("symlink write must fail");
    assert_eq!(error.raw_os_error(), Some(libc::ELOOP));
    assert!(!escaped_path.exists());
}

fn read(directory: &Directory, name: &str) -> io::Result<Vec<u8>> {
    let mut content = Vec::new();
    let (mut file, len) = directory.open_file(OsStr::new(name))?;
    io::Read::read_to_end(&mut file, &mut content)?;
    assert_eq!(len, content.len() as u64);
    Ok(content)
}

fn staged(directory: &Directory, name: &str, content: &[u8]) -> StagedFile {
    let mut staged = StagedFile::create(directory.again().unwrap(), OsStr::new(name)).unwrap();
    staged.write(content).unwrap();
    staged
}

fn names_in(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn a_way_below_a_directory_is_made_only_on_demand_and_leads_downwards() {
    let temp_dir = TempDir::new().unwrap();
    let root = Directory::open(temp_dir.path()).unwrap();
    let way = Path::new("a/./b");
    let missing = root.beneath(way, false).unwrap_err();
    assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    assert!(names_in(temp_dir.path()).is_empty());

    let made = root.beneath(way, true).unwrap();
    assert_eq!(made.path(), temp_dir.path().join("a/b"));
    assert!(temp_dir.path().join("a/b").is_dir());
    assert!(root.beneath(way, false).is_ok());
    assert_eq!(
        root.beneath(Path::new(""), false).unwrap().path(),
        root.path()
    );

    for upwards in ["..", "a/../..", "/", "/a"] {
        let refused = root.beneath(Path::new(upwards), true).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{upwards}");
    }
}

#[test]
fn a_file_on_the_way_is_no_directory() {
    let temp_dir = TempDir::new().unwrap();
    fs::write(temp_dir.path().join("file"), "content").unwrap();
    let root = Directory::open(temp_dir.path()).unwrap();
    for way in ["file", "file/below"] {
        let refused = root.beneath(Path::new(way), true).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{way}");
    }
    assert!(Directory::open(&temp_dir.path().join("file")).is_err());
    assert_eq!(read(&root, "file").unwrap(), b"content");
}

#[cfg(unix)]
#[test]
fn no_step_below_a_directory_follows_a_link() {
    use std::os::unix::fs::symlink;
    let temp_dir = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    fs::write(outside.path().join("secret"), "secret").unwrap();
    symlink(outside.path(), temp_dir.path().join("way")).unwrap();
    symlink(outside.path().join("secret"), temp_dir.path().join("name")).unwrap();
    symlink(outside.path().join("new"), temp_dir.path().join("nowhere")).unwrap();
    let root = Directory::open(temp_dir.path()).unwrap();

    for way in ["way", "way/below", "nowhere"] {
        let refused = root.beneath(Path::new(way), true).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{way}");
    }
    let refused = read(&root, "name").unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);

    // A link counts as something that has the name, wherever it leads.
    for name in ["name", "nowhere"] {
        assert!(!staged(&root, name, b"new").publish(false).unwrap());
    }
    assert_eq!(names_in(outside.path()), ["secret"]);
    assert_eq!(
        fs::read(outside.path().join("secret")).unwrap(),
        b"secret".as_slice()
    );
    // The root itself may be reached over a link.
    let root = Directory::open(&temp_dir.path().join("way")).unwrap();
    assert_eq!(read(&root, "secret").unwrap(), b"secret");
}

#[cfg(unix)]
#[test]
fn a_directory_stays_the_one_that_was_opened() {
    let temp_dir = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let root = Directory::open(temp_dir.path()).unwrap();
    let inbox = root.beneath(Path::new("inbox"), true).unwrap();
    let file = staged(&inbox, "file", b"content");

    // Somebody moves the directory away and puts a link in its place.
    fs::rename(
        temp_dir.path().join("inbox"),
        temp_dir.path().join("elsewhere"),
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.path(), temp_dir.path().join("inbox")).unwrap();

    assert!(file.publish(false).unwrap());
    drop(file);
    assert!(names_in(outside.path()).is_empty());
    assert_eq!(names_in(&temp_dir.path().join("elsewhere")), ["file"]);
}

#[cfg(unix)]
#[test]
fn a_named_pipe_is_refused_at_once() {
    let temp_dir = TempDir::new().unwrap();
    let pipe = temp_dir.path().join("pipe");
    nix::unistd::mkfifo(&pipe, Mode::from_bits_truncate(0o600)).unwrap();
    let root = Directory::open(temp_dir.path()).unwrap();
    // Opened in the usual way, each of them would wait for a writer.
    assert!(root.open_file(OsStr::new("pipe")).is_err());
    assert!(open_regular_file(&pipe).is_err());
}

#[test]
fn a_staged_file_appears_whole_or_not_at_all() {
    let temp_dir = TempDir::new().unwrap();
    let root = Directory::open(temp_dir.path()).unwrap();

    let first = staged(&root, "file", b"first");
    assert_eq!(first.path(), temp_dir.path().join("file"));
    assert!(!first.path().exists());
    assert!(first.publish(false).unwrap());
    drop(first);
    assert_eq!(names_in(temp_dir.path()), ["file"]);
    assert_eq!(read(&root, "file").unwrap(), b"first");

    // What has the name keeps it, unless it may be replaced.
    let second = staged(&root, "file", b"second");
    assert!(!second.publish(false).unwrap());
    assert_eq!(second.open_published().unwrap().1, 5);
    assert_eq!(read(&root, "file").unwrap(), b"first");
    assert!(second.publish(true).unwrap());
    drop(second);
    assert_eq!(names_in(temp_dir.path()), ["file"]);
    assert_eq!(read(&root, "file").unwrap(), b"second");

    // One that is given up leaves nothing.
    drop(staged(&root, "other", b"half"));
    assert_eq!(names_in(temp_dir.path()), ["file"]);
}

#[test]
fn a_regular_file_is_opened_and_nothing_else() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("file");
    assert_eq!(
        open_regular_file(&path).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    fs::write(&path, "content").unwrap();
    assert_eq!(open_regular_file(&path).unwrap().1, 7);
    assert!(open_regular_file(temp_dir.path()).is_err());
}
