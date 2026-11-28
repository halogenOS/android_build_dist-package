// SPDX-License-Identifier: GPL-3.0-only

//! The reading of a compressed EROFS file of many physical clusters.

use std::rc::Rc;

use byte_io::{Body, to_len};
use fs_read::testing::RecordingSource;
use fs_read::testing::erofs_compressed::{
    CompressedImage, Extent, FILE_NAME, Head, IndexKind, Stored, lz4_repeating, repeated,
};
use fs_read::testing::erofs_image::BLOCK;
use fs_read::{Entry, walk};

const CLUSTER_BITS_ABOVE_BLOCK: u8 = 6;
const CLUSTER: usize = BLOCK << CLUSTER_BITS_ABOVE_BLOCK;
const TAIL: usize = 777;
const SIZE: usize = (4 << 30) + 5 * CLUSTER + TAIL;
const CLUSTERS: usize = SIZE.div_ceil(CLUSTER);

const CYCLE: usize = 3;
const STORED: usize = CYCLE + 1;
const UNIT_LEN: usize = 16;

fn stored_of(cluster: usize) -> usize {
    if cluster == CLUSTERS - 1 {
        CYCLE
    } else {
        cluster % CYCLE
    }
}

fn decoded_len_of(stored: usize) -> usize {
    if stored == CYCLE { TAIL } else { CLUSTER }
}

fn unit_of(stored: usize) -> [u8; UNIT_LEN] {
    std::array::from_fn(|at| u8::try_from((stored + 1) * UNIT_LEN + at).unwrap())
}

fn large_image() -> Vec<u8> {
    let mut image = CompressedImage::new(to_len(SIZE), IndexKind::Full);
    image.cluster_bits_above_block = CLUSTER_BITS_ABOVE_BLOCK;
    image.extended_inode = true;
    image.stored = (0..STORED)
        .map(|stored| Stored::lz4(lz4_repeating(&unit_of(stored), decoded_len_of(stored)), 1))
        .collect();
    image.extents = (0..CLUSTERS)
        .map(|cluster| Extent {
            start: to_len(cluster * CLUSTER),
            head: Head::Head1,
            stored: stored_of(cluster),
        })
        .collect();
    image.build()
}

struct Expected {
    pclusters: Vec<Vec<u8>>,
}

impl Expected {
    fn new() -> Self {
        Self {
            pclusters: (0..STORED)
                .map(|stored| repeated(&unit_of(stored), decoded_len_of(stored)))
                .collect(),
        }
    }

    fn matches(&self, mut offset: usize, mut bytes: &[u8]) -> bool {
        while !bytes.is_empty() {
            let within = offset % CLUSTER;
            let (now, later) = bytes.split_at(bytes.len().min(CLUSTER - within));
            let pcluster = &self.pclusters[stored_of(offset / CLUSTER)];
            if pcluster.get(within..within + now.len()) != Some(now) {
                return false;
            }
            offset += now.len();
            bytes = later;
        }
        true
    }
}

const READ_BUFFER: usize = 64 << 10;

fn read_compared(body: &dyn Body) -> usize {
    let expected = Expected::new();
    let mut reader = body.open().unwrap();
    let mut buf = vec![0; READ_BUFFER];
    let mut position = 0;
    loop {
        let read = reader.read(&mut buf).unwrap();
        if read == 0 {
            return position;
        }
        assert!(
            expected.matches(position, &buf[..read]),
            "the bytes from {position} on are not the bytes of the file"
        );
        position += read;
    }
}

fn walk_image(image: Vec<u8>) -> (Rc<RecordingSource>, Rc<dyn Body>) {
    let recording = Rc::new(RecordingSource::new(image));
    let entries = walk(Rc::<RecordingSource>::clone(&recording)).unwrap();
    let body = entries
        .into_iter()
        .find_map(|(path, entry)| match entry {
            Entry::File { body } if path == FILE_NAME => Some(body),
            _ => None,
        })
        .expect("the image has the file");
    (recording, body)
}

fn longest_read(recording: &RecordingSource, first: usize) -> u64 {
    recording.reads()[first..]
        .iter()
        .map(|read| read.end - read.start)
        .max()
        .unwrap()
}

#[test]
fn a_compressed_file_over_4_gib_is_read_whole() {
    let (recording, body) = walk_image(large_image());
    let reads_of_the_walk = recording.read_count();

    assert_eq!(body.len(), to_len(SIZE));
    assert_eq!(read_compared(body.as_ref()), SIZE);
    assert!(longest_read(&recording, reads_of_the_walk) <= to_len(BLOCK));
}
