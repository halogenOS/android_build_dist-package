// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use byte_io::to_len;
use release::PackageFacts;
use zip_records::LOCAL_HEADER_LEN;

use crate::PackageError;
use crate::metadata::{EntrySpan, Listing, PackageMetadata, PropertyFileTexts, PropertyFiles};
use crate::names::{
    APEX_INFO_ENTRY, AVB_PUBLIC_KEY_ENTRY, CARE_MAP_ENTRY, METADATA_ENTRY, METADATA_PROTO_ENTRY,
    PAYLOAD_ENTRY, PROPERTIES_ENTRY,
};
use crate::zip::{Entry, Method};

const LISTED_ENTRIES: [&str; 6] = [
    PAYLOAD_ENTRY,
    PROPERTIES_ENTRY,
    APEX_INFO_ENTRY,
    CARE_MAP_ENTRY,
    METADATA_ENTRY,
    METADATA_PROTO_ENTRY,
];
const UNSIGNED_ORDER: [&str; 5] = [
    PAYLOAD_ENTRY,
    PROPERTIES_ENTRY,
    CARE_MAP_ENTRY,
    APEX_INFO_ENTRY,
    AVB_PUBLIC_KEY_ENTRY,
];
const PYTHON_ZIP64_EXTRA_LEN: u64 = 20;

#[derive(Clone, Copy)]
pub(crate) struct EntryShape {
    pub name: &'static str,
    pub size: u64,
    pub method: Method,
}

impl EntryShape {
    pub(crate) fn stored(name: &'static str, size: u64) -> Self {
        Self {
            name,
            size,
            method: Method::Stored,
        }
    }
}

pub(crate) fn entry_order(shapes: Vec<EntryShape>) -> Vec<&'static str> {
    EntryPlaces::new(shapes).names().collect()
}

#[derive(Clone, Copy)]
struct EntryPlace {
    shape: EntryShape,
    offset: u64,
    data_offset: u64,
}

pub(crate) struct EntryPlaces {
    places: Vec<EntryPlace>,
    pub end: u64,
}

impl EntryPlaces {
    fn new(mut shapes: Vec<EntryShape>) -> Self {
        shapes.sort_by_key(|shape| (matches!(shape.method, Method::Deflated { .. }), shape.name));
        let mut end = 0;
        let places = shapes
            .into_iter()
            .map(|shape| {
                let entry = Entry {
                    name: shape.name,
                    crc: 0,
                    size: shape.size,
                    offset: end,
                    method: shape.method,
                };
                let place = EntryPlace {
                    shape,
                    offset: end,
                    data_offset: end + to_len(entry.local_header().len()),
                };
                end += entry.len_in_file();
                place
            })
            .collect();
        Self { places, end }
    }

    fn place(&self, name: &str) -> Option<&EntryPlace> {
        self.places.iter().find(|place| place.shape.name == name)
    }

    pub(crate) fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.places.iter().map(|place| place.shape.name)
    }

    pub(crate) fn entry(&self, name: &str, crc: u32) -> Entry {
        let place = self
            .place(name)
            .expect("every entry named in this crate is placed");
        Entry {
            name: place.shape.name,
            crc,
            size: place.shape.size,
            offset: place.offset,
            method: place.shape.method,
        }
    }

    fn property_files(&self, payload_metadata_len: u64) -> PropertyFiles {
        let span = |place: &EntryPlace| EntrySpan {
            offset: place.data_offset,
            size: place.shape.size,
        };
        PropertyFiles {
            payload_metadata: EntrySpan {
                offset: span(self.place(PAYLOAD_ENTRY).expect("a package has a payload")).offset,
                size: payload_metadata_len,
            },
            entries: LISTED_ENTRIES
                .into_iter()
                .filter_map(|name| Some((name, Listing::At(span(self.place(name)?)))))
                .collect(),
        }
    }
}

fn reserved_property_files(shapes: &[EntryShape], payload_metadata_len: u64) -> PropertyFileTexts {
    let mut end = 0;
    let mut spans = Vec::new();
    for name in UNSIGNED_ORDER {
        let Some(shape) = shapes.iter().find(|shape| shape.name == name) else {
            continue;
        };
        let offset = end + python_local_header_len(shape);
        spans.push((
            name,
            EntrySpan {
                offset,
                size: shape.size,
            },
        ));
        end = offset + shape.size;
    }
    let span = |name| {
        spans
            .iter()
            .find_map(|&(spanned, span)| (spanned == name).then_some(span))
    };
    let entries = LISTED_ENTRIES
        .into_iter()
        .filter_map(|name| match name {
            METADATA_ENTRY | METADATA_PROTO_ENTRY => Some((name, Listing::Reserved)),
            _ => Some((name, Listing::At(span(name)?))),
        })
        .collect();
    PropertyFiles {
        payload_metadata: EntrySpan {
            offset: span(PAYLOAD_ENTRY).expect("a package has a payload").offset,
            size: payload_metadata_len,
        },
        entries,
    }
    .texts()
}

fn python_local_header_len(shape: &EntryShape) -> u64 {
    let zip64 = u128::from(shape.size) * 105 > u128::from(u32::MAX) * 100;
    to_len(LOCAL_HEADER_LEN + shape.name.len()) + if zip64 { PYTHON_ZIP64_EXTRA_LEN } else { 0 }
}

pub(crate) fn metadata_listing_itself(
    facts: &PackageFacts,
    shapes: &[EntryShape],
    payload_metadata_len: u64,
) -> Result<(PackageMetadata, EntryPlaces), PackageError> {
    let reserved = reserved_property_files(shapes, payload_metadata_len);
    let places_with = |metadata: &PackageMetadata| {
        let metadata_shapes = [
            (METADATA_ENTRY, metadata.text.len()),
            (METADATA_PROTO_ENTRY, metadata.proto.len()),
        ]
        .map(|(name, len)| EntryShape::stored(name, to_len(len)));
        EntryPlaces::new([shapes, &metadata_shapes].concat())
    };
    let mut metadata = PackageMetadata::default();
    loop {
        let places = places_with(&metadata);
        let property_files = places
            .property_files(payload_metadata_len)
            .texts()
            .padded_to(&reserved)?;
        let next = PackageMetadata::new(facts, &property_files);
        if next == metadata {
            return Ok((metadata, places));
        }
        metadata = next;
    }
}
