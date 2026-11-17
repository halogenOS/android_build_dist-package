// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use byte_file::FileBody;
use byte_io::{Body, SourceError, read_all};

const DIGITS: &[u8] = b"0123456789";

fn work_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("file-body-{name}"));
    match fs::remove_dir_all(&dir) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => panic!("{}: {error}", dir.display()),
    }
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn body_at(path: &Path) -> FileBody {
    FileBody::find(path)
        .unwrap()
        .expect("the path is a regular file")
}

#[test]
fn a_regular_file_is_found_with_its_length() {
    let dir = work_dir("length");
    fs::write(dir.join("file"), DIGITS).unwrap();

    let body = body_at(&dir.join("file"));

    assert_eq!(body.len(), 10);
    assert!(!body.is_empty());
}

#[test]
fn a_body_delivers_the_bytes_of_the_file_on_every_read() {
    let dir = work_dir("repeated");
    fs::write(dir.join("file"), DIGITS).unwrap();
    let body = body_at(&dir.join("file"));

    assert_eq!(read_all(&body).unwrap(), DIGITS);
    assert_eq!(read_all(&body).unwrap(), DIGITS);
}

#[test]
fn an_empty_file_is_an_empty_body() {
    let dir = work_dir("empty");
    fs::write(dir.join("file"), b"").unwrap();

    let body = body_at(&dir.join("file"));

    assert!(body.is_empty());
    assert_eq!(read_all(&body).unwrap(), b"");
}

#[test]
fn nothing_at_the_path_is_not_a_file() {
    let dir = work_dir("nothing");

    assert!(FileBody::find(&dir.join("absent")).unwrap().is_none());
}

#[test]
fn a_directory_is_not_a_file() {
    let dir = work_dir("directory");
    fs::create_dir(dir.join("folder")).unwrap();

    assert!(FileBody::find(&dir.join("folder")).unwrap().is_none());
}

#[test]
fn a_symbolic_link_to_a_file_is_not_a_file() {
    let dir = work_dir("link");
    fs::write(dir.join("target"), DIGITS).unwrap();
    symlink(dir.join("target"), dir.join("link")).unwrap();

    assert!(FileBody::find(&dir.join("link")).unwrap().is_none());
}

#[test]
fn a_path_below_a_file_is_not_a_file() {
    let dir = work_dir("below-file");
    fs::write(dir.join("file"), DIGITS).unwrap();

    assert!(FileBody::find(&dir.join("file/inside")).unwrap().is_none());
}

#[test]
fn a_path_through_a_link_that_leads_to_itself_is_an_error() {
    let dir = work_dir("loop");
    symlink(dir.join("loop"), dir.join("loop")).unwrap();

    assert!(FileBody::find(&dir.join("loop/inside")).is_err());
}

#[test]
fn a_file_is_found_exactly_when_the_process_can_open_it() {
    let dir = work_dir("unreadable");
    let path = dir.join("file");
    fs::write(&path, DIGITS).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();

    let opened = File::open(&path).err().map(|error| error.kind());
    let found = FileBody::find(&path).err().map(|error| error.kind());

    assert_eq!(found, opened);
}

#[test]
fn a_file_that_is_gone_at_the_open_fails_as_io() {
    let dir = work_dir("gone");
    fs::write(dir.join("file"), DIGITS).unwrap();
    let body = body_at(&dir.join("file"));
    fs::remove_file(dir.join("file")).unwrap();

    let Err(error) = body.open() else {
        panic!("the file is gone");
    };

    assert!(matches!(error, SourceError::Io(_)), "{error}");
}

#[test]
fn a_file_that_shrinks_after_the_lookup_fails_the_read_as_io() {
    let dir = work_dir("shrinks");
    fs::write(dir.join("file"), DIGITS).unwrap();
    let body = body_at(&dir.join("file"));
    fs::write(dir.join("file"), b"01").unwrap();

    assert!(matches!(read_all(&body), Err(SourceError::Io(_))));
}
