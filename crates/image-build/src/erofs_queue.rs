// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use byte_io::{clamp_len, to_len};
use fs_read::StoredRun;

const SEGMENT_LEN: u64 = 16 * 1024 * 1024;
const REFILL_HEAD: usize = 4000 * 1024;
const QUEUE_LEN: usize = 2 * REFILL_HEAD;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RunNotAtQueueHead {
    pub(crate) file_offset: u64,
}

pub(crate) fn queued_lens(
    size: u64,
    runs: &[StoredRun],
    block_len: usize,
) -> Result<Vec<usize>, RunNotAtQueueHead> {
    let mut lens = Vec::with_capacity(runs.len());
    let mut runs = runs.iter();
    let mut segment_start = 0;
    while segment_start < size {
        let mut remaining = (size - segment_start).min(SEGMENT_LEN);
        let mut queue_start = segment_start;
        let mut head = 0;
        let mut tail = 0;
        while remaining > 0 {
            let read = clamp_len(remaining, QUEUE_LEN - tail);
            tail += read;
            remaining -= to_len(read);
            while head < tail {
                let queued = tail - head;
                if queued <= block_len && remaining > 0 {
                    break;
                }
                let at = queue_start + to_len(head);
                let run = runs
                    .next()
                    .filter(|run| run.file_offset == at && run.len <= to_len(queued))
                    .ok_or(RunNotAtQueueHead { file_offset: at })?;
                lens.push(queued);
                head += clamp_len(run.len, queued);
                if remaining > 0 && head >= REFILL_HEAD {
                    let moved = head / block_len * block_len;
                    queue_start += to_len(moved);
                    head -= moved;
                    tail -= moved;
                    break;
                }
            }
        }
        segment_start += SEGMENT_LEN;
    }
    match runs.next() {
        Some(run) => Err(RunNotAtQueueHead {
            file_offset: run.file_offset,
        }),
        None => Ok(lens),
    }
}

#[cfg(test)]
mod tests {
    use fs_read::{Lz4Padding, RunCoding};

    use super::*;

    const BLOCK_LEN: usize = 4096;

    fn run(file_offset: u64, len: u64) -> StoredRun {
        StoredRun {
            file_offset,
            len,
            image_offset: 0,
            coding: RunCoding::Lz4 {
                stored_len: BLOCK_LEN,
                padding: Lz4Padding::ZerosBefore,
            },
        }
    }

    #[test]
    fn each_pcluster_is_compressed_from_the_rest_of_the_file() {
        let lens = queued_lens(10_000, &[run(0, 6000), run(6000, 4000)], BLOCK_LEN);
        assert_eq!(lens, Ok(vec![10_000, 4000]));
    }

    #[test]
    fn a_run_that_starts_off_the_head_of_the_queue_is_refused() {
        let lens = queued_lens(10_000, &[run(0, 6000), run(5000, 5000)], BLOCK_LEN);
        assert_eq!(lens, Err(RunNotAtQueueHead { file_offset: 6000 }));
    }

    #[test]
    fn a_run_after_the_end_of_the_file_is_refused() {
        let lens = queued_lens(6000, &[run(0, 6000), run(6000, 10)], BLOCK_LEN);
        assert_eq!(lens, Err(RunNotAtQueueHead { file_offset: 6000 }));
    }
}
