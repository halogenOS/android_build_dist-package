// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;
use std::iter;
use std::ops::Range;

/// A set of byte offsets, stored as ranges in the order of their starts, where no two ranges
/// overlap or meet.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RangeSet {
    ends_by_start: BTreeMap<u64, u64>,
}

impl RangeSet {
    /// Adds the offsets of `range`, joined with every overlapping or adjacent range of the set.
    pub fn insert(&mut self, range: Range<u64>) {
        if range.is_empty() {
            return;
        }
        let (mut start, mut end) = (range.start, range.end);
        if let Some((&before_start, &before_end)) = self.ends_by_start.range(..start).next_back()
            && before_end >= start
        {
            start = before_start;
            end = end.max(before_end);
        }
        let joined: Vec<(u64, u64)> = self
            .ends_by_start
            .range(start..=end)
            .map(|(&joined_start, &joined_end)| (joined_start, joined_end))
            .collect();
        for (joined_start, joined_end) in joined {
            let _joined_into_the_new_range = self.ends_by_start.remove(&joined_start);
            end = end.max(joined_end);
        }
        let _no_range_started_here = self.ends_by_start.insert(start, end);
    }

    /// The parts of `range` missing from the set, in the order of their starts.
    pub fn missing(&self, range: Range<u64>) -> impl Iterator<Item = Range<u64>> + '_ {
        let range = range.start..range.end.max(range.start);
        let reaching_in = self
            .ends_by_start
            .range(..range.start)
            .next_back()
            .filter(|&(_, &end)| end > range.start);
        let covered = reaching_in
            .into_iter()
            .chain(self.ends_by_start.range(range.clone()))
            .map(move |(&start, &end)| start.max(range.start)..end.min(range.end));
        covered
            .chain(iter::once(range.end..range.end))
            .scan(range.start, |from, covered| {
                let gap = *from..covered.start;
                *from = covered.end;
                Some(gap)
            })
            .filter(|gap| !gap.is_empty())
    }

    /// The ranges of the set, in the order of their starts.
    pub fn ranges(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        self.ends_by_start.iter().map(|(&start, &end)| start..end)
    }
}

impl FromIterator<Range<u64>> for RangeSet {
    fn from_iter<T: IntoIterator<Item = Range<u64>>>(ranges: T) -> Self {
        let mut set = Self::default();
        set.extend(ranges);
        set
    }
}

impl Extend<Range<u64>> for RangeSet {
    fn extend<T: IntoIterator<Item = Range<u64>>>(&mut self, ranges: T) {
        ranges.into_iter().for_each(|range| self.insert(range));
    }
}
