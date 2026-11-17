// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use byte_file::PartialFile;

fn target(name: &str) -> PathBuf {
    let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("partial-file-{name}"));
    remove_if_present(&target);
    remove_if_present(&partial_of(&target));
    target
}

fn partial_of(target: &Path) -> PathBuf {
    let mut name = target.file_name().unwrap().to_owned();
    name.push(".partial");
    target.with_file_name(name)
}

fn remove_if_present(path: &Path) {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => panic!("{}: {error}", path.display()),
    }
}

#[test]
fn the_bytes_are_under_the_partial_name_until_the_commit() {
    let target = target("until-commit");
    let mut file = PartialFile::create(&target).unwrap();
    file.write_all(b"image").unwrap();
    file.flush().unwrap();
    assert!(!target.exists());
    assert_eq!(fs::read(partial_of(&target)).unwrap(), b"image");
    file.commit().unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"image");
    assert!(!partial_of(&target).exists());
}

#[test]
fn a_commit_flushes_the_bytes_that_the_writer_still_buffers() {
    let target = target("flush");
    let mut file = PartialFile::create(&target).unwrap();
    file.write_all(b"short").unwrap();
    file.commit().unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"short");
}

#[test]
fn a_file_that_is_dropped_without_a_commit_leaves_nothing() {
    let target = target("dropped");
    let mut file = PartialFile::create(&target).unwrap();
    file.write_all(b"half an image").unwrap();
    drop(file);
    assert!(!target.exists());
    assert!(!partial_of(&target).exists());
}

#[test]
fn a_discarded_file_leaves_nothing_and_a_file_at_the_target_stays() {
    let target = target("discard");
    fs::write(&target, b"old").unwrap();
    let mut file = PartialFile::create(&target).unwrap();
    file.write_all(b"half an image").unwrap();
    file.discard().unwrap();
    assert!(!partial_of(&target).exists());
    assert_eq!(fs::read(&target).unwrap(), b"old");
}

#[test]
fn discarding_a_file_that_is_gone_is_no_error() {
    let target = target("discard-gone");
    let file = PartialFile::create(&target).unwrap();
    fs::remove_file(partial_of(&target)).unwrap();
    file.discard().unwrap();
}

#[test]
fn a_discard_that_cannot_remove_the_file_returns_the_error() {
    let target = target("discard-fails");
    let file = PartialFile::create(&target).unwrap();
    let partial = partial_of(&target);
    fs::remove_file(&partial).unwrap();
    fs::create_dir(&partial).unwrap();
    let result = file.discard();
    fs::remove_dir(&partial).unwrap();
    let _error = result.unwrap_err();
}

#[test]
fn a_file_at_the_target_stays_when_the_new_one_is_dropped_and_is_replaced_on_commit() {
    let target = target("replace");
    fs::write(&target, b"old").unwrap();
    drop(PartialFile::create(&target).unwrap());
    assert_eq!(fs::read(&target).unwrap(), b"old");

    let mut file = PartialFile::create(&target).unwrap();
    file.write_all(b"new").unwrap();
    file.commit().unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"new");
}

#[test]
fn a_partial_file_of_an_earlier_run_is_replaced() {
    let target = target("stale");
    fs::write(partial_of(&target), b"left over from a crash").unwrap();
    let mut file = PartialFile::create(&target).unwrap();
    file.write_all(b"fresh").unwrap();
    file.commit().unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"fresh");
}

#[test]
fn a_commit_that_cannot_rename_returns_the_error_and_removes_the_partial_file() {
    let target = target("rename-fails");
    let mut file = PartialFile::create(&target).unwrap();
    file.write_all(b"image").unwrap();
    fs::create_dir(&target).unwrap();
    let _error = file.commit().unwrap_err();
    let partial_left = partial_of(&target).exists();
    fs::remove_dir(&target).unwrap();
    assert!(!partial_left);
}

#[test]
fn a_name_that_the_file_system_refuses_with_the_suffix_fails_the_creation() {
    let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("t".repeat(250));
    let _error = PartialFile::create(&target).unwrap_err();
    assert!(!target.exists());
}

#[test]
fn a_target_that_is_not_a_regular_file_is_refused_before_a_file_is_created() {
    let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("partial-file-directory");
    fs::create_dir_all(&target).unwrap();
    let result = PartialFile::create(&target);
    let partial_created = partial_of(&target).exists();
    fs::remove_dir(&target).unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert!(!partial_created);
}

#[test]
fn a_symbolic_link_at_the_target_is_replaced_and_not_written_through() {
    let target = target("symlink");
    let original = target.with_file_name("partial-file-symlink-original");
    fs::write(&original, b"original").unwrap();
    symlink(&original, &target).unwrap();
    let mut file = PartialFile::create(&target).unwrap();
    file.write_all(b"image").unwrap();
    file.commit().unwrap();
    assert!(!fs::symlink_metadata(&target).unwrap().is_symlink());
    assert_eq!(fs::read(&target).unwrap(), b"image");
    assert_eq!(fs::read(&original).unwrap(), b"original");
}

#[test]
fn a_directory_that_is_missing_fails_the_creation() {
    let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("partial-file-no-such-directory")
        .join("vendor.img");
    let error = PartialFile::create(&target).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
}

#[test]
fn a_path_without_a_file_name_fails_the_creation() {
    let error = PartialFile::create(Path::new("/")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}
