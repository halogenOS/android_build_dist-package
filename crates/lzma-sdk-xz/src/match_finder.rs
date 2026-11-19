// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use byte_io::usize_from_u32;

const HASH_2_SIZE: usize = 1 << 10;
const HASH_3_SIZE: usize = 1 << 16;
const FIX_3_HASH_SIZE: usize = HASH_2_SIZE;
const FIX_4_HASH_SIZE: usize = HASH_2_SIZE + HASH_3_SIZE;
const EMPTY: u32 = 0;
const CRC_SHIFT: u32 = 5;
const MIN_HASH_MASK: u32 = (1 << 16) - 1;
const MIN_HASH_BYTES: u32 = 4;

static CRC: [u32; 256] = crc_table();

const fn crc_table() -> [u32; 256] {
    let mut table = [0; 256];
    let mut byte: u32 = 0;
    while byte < 256 {
        let mut r = byte;
        let mut bit = 0;
        while bit < 8 {
            r = (r >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(r & 1));
            bit += 1;
        }
        table[usize_from_u32(byte)] = r;
        byte += 1;
    }
    table
}

pub(crate) struct MatchFinder<'a> {
    data: &'a [u8],
    pos: u32,
    cyclic_pos: usize,
    cyclic_size: u32,
    match_max_len: u32,
    cut_value: u32,
    hash_mask: u32,
    hash: Vec<u32>,
    son: Vec<u32>,
}

impl<'a> MatchFinder<'a> {
    pub(crate) fn new(data: &'a [u8], dict_size: u32, match_max_len: u32, cut_value: u32) -> Self {
        let hash_mask = hash_mask(dict_size);
        let cyclic_size = dict_size + 1;
        Self {
            data,
            pos: 1,
            cyclic_pos: 1,
            cyclic_size,
            match_max_len,
            cut_value,
            hash_mask,
            hash: vec![EMPTY; FIX_4_HASH_SIZE + usize_from_u32(hash_mask) + 1],
            son: vec![EMPTY; 2 * usize_from_u32(cyclic_size)],
        }
    }

    pub(crate) fn data(&self) -> &'a [u8] {
        self.data
    }

    pub(crate) fn position(&self) -> usize {
        usize_from_u32(self.pos - 1)
    }

    pub(crate) fn available(&self) -> u32 {
        u32::try_from(self.data.len() - self.position()).expect("the input is below 4 GiB")
    }

    fn len_limit(&self) -> u32 {
        self.match_max_len.min(self.available())
    }

    pub(crate) fn find_matches(&mut self, distances: &mut [u32]) -> usize {
        let len_limit = self.len_limit();
        if len_limit < MIN_HASH_BYTES {
            self.move_pos();
            return 0;
        }
        let data = self.data;
        let cur = self.position();
        let (h2, h3, hv) = self.hashes(cur);
        let pos = self.pos;
        let d2 = pos - self.hash[h2];
        let d3 = pos - self.hash[FIX_3_HASH_SIZE + h3];
        let cur_match = self.hash[FIX_4_HASH_SIZE + hv];
        self.hash[h2] = pos;
        self.hash[FIX_3_HASH_SIZE + h3] = pos;
        self.hash[FIX_4_HASH_SIZE + hv] = pos;

        let reach = self.cyclic_size.min(pos);
        let starts_match =
            |distance: u32| distance < reach && data[cur - usize_from_u32(distance)] == data[cur];
        let mut count = 0;
        let found = if starts_match(d2) {
            distances[0] = 2;
            distances[1] = d2 - 1;
            count = 2;
            if data[cur - usize_from_u32(d2) + 2] == data[cur + 2] {
                Some(d2)
            } else if starts_match(d3) {
                distances[3] = d3 - 1;
                count = 4;
                Some(d3)
            } else {
                None
            }
        } else if starts_match(d3) {
            distances[1] = d3 - 1;
            count = 2;
            Some(d3)
        } else {
            None
        };

        let mut max_len = 3;
        if let Some(distance) = found {
            max_len = self.extend(cur, distance, max_len, len_limit);
            distances[count - 2] = max_len;
            if max_len == len_limit {
                self.skip_matches(len_limit, cur_match);
                self.move_pos();
                return count;
            }
        }
        let count = self.tree_matches(len_limit, cur_match, distances, count, max_len);
        self.move_pos();
        count
    }

    pub(crate) fn skip(&mut self, num: u32) {
        for _ in 0..num {
            let len_limit = self.len_limit();
            if len_limit < MIN_HASH_BYTES {
                self.move_pos();
                continue;
            }
            let (h2, h3, hv) = self.hashes(self.position());
            let cur_match = self.hash[FIX_4_HASH_SIZE + hv];
            self.hash[h2] = self.pos;
            self.hash[FIX_3_HASH_SIZE + h3] = self.pos;
            self.hash[FIX_4_HASH_SIZE + hv] = self.pos;
            self.skip_matches(len_limit, cur_match);
            self.move_pos();
        }
    }

    fn hashes(&self, cur: usize) -> (usize, usize, usize) {
        let data = self.data;
        let temp = CRC[usize::from(data[cur])] ^ u32::from(data[cur + 1]);
        let h2 = usize_from_u32(temp) & (HASH_2_SIZE - 1);
        let temp = temp ^ (u32::from(data[cur + 2]) << 8);
        let h3 = usize_from_u32(temp) & (HASH_3_SIZE - 1);
        let hv = (temp ^ (CRC[usize::from(data[cur + 3])] << CRC_SHIFT)) & self.hash_mask;
        (h2, h3, usize_from_u32(hv))
    }

    fn extend(&self, cur: usize, distance: u32, len: u32, len_limit: u32) -> u32 {
        let back = cur - usize_from_u32(distance);
        (len..len_limit)
            .find(|&at| self.data[back + usize_from_u32(at)] != self.data[cur + usize_from_u32(at)])
            .unwrap_or(len_limit)
    }

    fn node(&self, delta: u32) -> usize {
        let delta = usize_from_u32(delta);
        let slot = if self.cyclic_pos < delta {
            self.cyclic_pos + usize_from_u32(self.cyclic_size) - delta
        } else {
            self.cyclic_pos - delta
        };
        slot << 1
    }

    fn tree_matches(
        &mut self,
        len_limit: u32,
        mut cur_match: u32,
        distances: &mut [u32],
        mut count: usize,
        mut max_len: u32,
    ) -> usize {
        let data = self.data;
        let pos = self.pos;
        let cur = self.position();
        let mut ptr0 = (self.cyclic_pos << 1) + 1;
        let mut ptr1 = self.cyclic_pos << 1;
        let (mut len0, mut len1) = (0, 0);
        let oldest = pos.saturating_sub(self.cyclic_size);
        let mut cut = self.cut_value;
        while oldest < cur_match {
            let delta = pos - cur_match;
            let pair = self.node(delta);
            let back = cur - usize_from_u32(delta);
            let mut len = len0.min(len1);
            let pair0 = self.son[pair];
            if data[back + usize_from_u32(len)] == data[cur + usize_from_u32(len)] {
                len += 1;
                if len != len_limit
                    && data[back + usize_from_u32(len)] == data[cur + usize_from_u32(len)]
                {
                    len += 1;
                    while len != len_limit
                        && data[back + usize_from_u32(len)] == data[cur + usize_from_u32(len)]
                    {
                        len += 1;
                    }
                }
                if max_len < len {
                    max_len = len;
                    distances[count] = len;
                    distances[count + 1] = delta - 1;
                    count += 2;
                    if len == len_limit {
                        self.son[ptr1] = pair0;
                        self.son[ptr0] = self.son[pair + 1];
                        return count;
                    }
                }
            }
            if data[back + usize_from_u32(len)] < data[cur + usize_from_u32(len)] {
                self.son[ptr1] = cur_match;
                cur_match = self.son[pair + 1];
                ptr1 = pair + 1;
                len1 = len;
            } else {
                self.son[ptr0] = cur_match;
                cur_match = self.son[pair];
                ptr0 = pair;
                len0 = len;
            }
            cut -= 1;
            if cut == 0 {
                break;
            }
        }
        self.son[ptr0] = EMPTY;
        self.son[ptr1] = EMPTY;
        count
    }

    fn skip_matches(&mut self, len_limit: u32, mut cur_match: u32) {
        let data = self.data;
        let pos = self.pos;
        let cur = self.position();
        let mut ptr0 = (self.cyclic_pos << 1) + 1;
        let mut ptr1 = self.cyclic_pos << 1;
        let (mut len0, mut len1) = (0, 0);
        let oldest = pos.saturating_sub(self.cyclic_size);
        let mut cut = self.cut_value;
        while oldest < cur_match {
            let delta = pos - cur_match;
            let pair = self.node(delta);
            let back = cur - usize_from_u32(delta);
            let mut len = len0.min(len1);
            if data[back + usize_from_u32(len)] == data[cur + usize_from_u32(len)] {
                len += 1;
                while len != len_limit
                    && data[back + usize_from_u32(len)] == data[cur + usize_from_u32(len)]
                {
                    len += 1;
                }
                if len == len_limit {
                    self.son[ptr1] = self.son[pair];
                    self.son[ptr0] = self.son[pair + 1];
                    return;
                }
            }
            if data[back + usize_from_u32(len)] < data[cur + usize_from_u32(len)] {
                self.son[ptr1] = cur_match;
                cur_match = self.son[pair + 1];
                ptr1 = pair + 1;
                len1 = len;
            } else {
                self.son[ptr0] = cur_match;
                cur_match = self.son[pair];
                ptr0 = pair;
                len0 = len;
            }
            cut -= 1;
            if cut == 0 {
                break;
            }
        }
        self.son[ptr0] = EMPTY;
        self.son[ptr1] = EMPTY;
    }

    fn move_pos(&mut self) {
        self.pos += 1;
        self.cyclic_pos += 1;
        if self.cyclic_pos == usize_from_u32(self.cyclic_size) {
            self.cyclic_pos = 0;
        }
    }
}

fn hash_mask(history_size: u32) -> u32 {
    let mut hs = history_size.saturating_sub(1);
    hs |= hs >> 1;
    hs |= hs >> 2;
    hs |= hs >> 4;
    hs |= hs >> 8;
    hs >>= 1;
    if hs >= 1 << 24 {
        hs >>= 1;
    }
    hs | MIN_HASH_MASK
}
