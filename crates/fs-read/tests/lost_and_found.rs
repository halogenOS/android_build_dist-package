// SPDX-License-Identifier: GPL-3.0-only

//! The removal of `/lost+found` from a walk.

use fs_read::{Entry, Walked, WalkedEntry};

fn walked_of(paths: &[&str]) -> Walked<()> {
    Walked {
        root: (),
        entries: paths
            .iter()
            .map(|path| WalkedEntry {
                path: (*path).to_owned(),
                entry: Entry::Dir,
                metadata: (),
            })
            .collect(),
    }
}

fn paths_of(walked: &Walked<()>) -> Vec<&str> {
    walked
        .entries
        .iter()
        .map(|entry| entry.path.as_str())
        .collect()
}

#[test]
fn the_directory_and_what_is_below_it_are_left_out() {
    let walked = walked_of(&[
        "bin",
        "lost+found",
        "lost+found/#12",
        "lost+found/sub",
        "lost+found/sub/#13",
        "lib",
    ]);

    let without = walked.without_lost_and_found();

    assert_eq!(paths_of(&without), ["bin", "lib"]);
}

#[test]
fn paths_that_only_look_like_lost_and_found_are_not_left_out() {
    let walked = walked_of(&["lost+found2", "lost+found2/a", "bin/lost+found"]);

    let without = walked.clone().without_lost_and_found();

    assert_eq!(paths_of(&without), paths_of(&walked));
}
