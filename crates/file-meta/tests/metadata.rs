//! The reading and writing of the metadata of a file and of its extended attributes.

use file_meta::{
    Capability, CapabilitySet, Metadata, MetadataError, Mode, NulPolicy, SelinuxLabel, Xattr,
};

const CND_CAPABILITY_VALUE: [u8; 20] = [
    0x01, 0x00, 0x00, 0x02, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

#[test]
fn capability_names_read_back_to_their_capability() {
    for capability in Capability::ALL {
        assert_eq!(
            capability.name().parse::<Capability>().unwrap(),
            *capability
        );
    }
}

#[test]
fn capability_name_with_prefix_or_wrong_case_is_unknown() {
    for text in ["CAP_NET_ADMIN", "net_admin", ""] {
        let err = text.parse::<Capability>().unwrap_err();
        assert!(
            matches!(&err, MetadataError::UnknownCapability(name) if name == text),
            "{text:?}: {err:?}"
        );
    }
}

#[test]
fn capability_set_of_cnd_encodes_to_the_reference_bytes() {
    let set: CapabilitySet = [
        Capability::NetBindService,
        Capability::NetAdmin,
        Capability::BlockSuspend,
    ]
    .into_iter()
    .collect();
    assert_eq!(set.bits(), 0x10_0000_1400);
    assert_eq!(set.to_xattr_value(), CND_CAPABILITY_VALUE);
}

#[test]
fn capability_value_of_cnd_decodes_to_its_three_capabilities() {
    let set = CapabilitySet::from_xattr_value(&CND_CAPABILITY_VALUE).unwrap();
    let capabilities: Vec<Capability> = set.iter().collect();
    assert_eq!(
        capabilities,
        [
            Capability::NetBindService,
            Capability::NetAdmin,
            Capability::BlockSuspend
        ]
    );
}

#[test]
fn every_single_capability_survives_encode_and_decode() {
    for capability in Capability::ALL {
        let set: CapabilitySet = [*capability].into_iter().collect();
        let decoded = CapabilitySet::from_xattr_value(&set.to_xattr_value()).unwrap();
        assert_eq!(decoded, set, "{}", capability.name());
        assert!(decoded.contains(*capability));
        assert_eq!(decoded.iter().count(), 1);
    }
}

fn first_bit_without_capability() -> u64 {
    let all: CapabilitySet = Capability::ALL.iter().copied().collect();
    1 << (u64::BITS - all.bits().leading_zeros())
}

#[test]
fn capability_bits_above_the_last_capability_are_an_error() {
    let above = first_bit_without_capability();
    let err = CapabilitySet::from_bits(above).unwrap_err();
    assert!(matches!(
        err,
        MetadataError::UnknownCapabilityBits { bits } if bits == above
    ));
    assert!(CapabilitySet::from_bits(above - 1).is_ok());
}

#[test]
fn capability_value_must_have_twenty_bytes() {
    for len in [0, 12, 19, 21, 24] {
        let err = CapabilitySet::from_xattr_value(&vec![0; len]).unwrap_err();
        assert!(
            matches!(err, MetadataError::CapabilityValueSize { len: found } if found == len),
            "{len}: {err:?}"
        );
    }
}

#[test]
fn capability_value_of_another_revision_is_an_error() {
    for revision in [0x0100_0000_u32, 0x0300_0000] {
        let mut value = CND_CAPABILITY_VALUE;
        value[..4].copy_from_slice(&(revision | 1).to_le_bytes());
        let err = CapabilitySet::from_xattr_value(&value).unwrap_err();
        assert!(
            matches!(err, MetadataError::CapabilityRevision { magic_etc } if magic_etc == revision | 1),
            "{revision:#x}: {err:?}"
        );
    }
}

#[test]
fn capability_value_without_exactly_the_effective_flag_is_an_error() {
    for flags in [0_u32, 3] {
        let mut value = CND_CAPABILITY_VALUE;
        value[..4].copy_from_slice(&(0x0200_0000 | flags).to_le_bytes());
        let err = CapabilitySet::from_xattr_value(&value).unwrap_err();
        assert!(
            matches!(err, MetadataError::CapabilityFlags { .. }),
            "{flags}: {err:?}"
        );
    }
}

#[test]
fn capability_value_with_an_inheritable_set_is_an_error() {
    for at in [8, 16] {
        let mut value = CND_CAPABILITY_VALUE;
        value[at] = 1;
        let err = CapabilitySet::from_xattr_value(&value).unwrap_err();
        assert!(
            matches!(err, MetadataError::CapabilityInheritable { inheritable } if inheritable != 0),
            "{at}: {err:?}"
        );
    }
}

#[test]
fn capability_value_with_a_nonexistent_capability_is_an_error() {
    let permitted = first_bit_without_capability().to_le_bytes();
    let mut value = CND_CAPABILITY_VALUE;
    value[4..8].copy_from_slice(&permitted[..4]);
    value[12..16].copy_from_slice(&permitted[4..]);
    let err = CapabilitySet::from_xattr_value(&value).unwrap_err();
    assert!(
        matches!(err, MetadataError::UnknownCapabilityBits { .. }),
        "{err:?}"
    );
}

#[test]
fn capability_value_without_a_capability_is_an_error() {
    let mut value = CND_CAPABILITY_VALUE;
    value[4..8].fill(0);
    value[12..16].fill(0);
    let err = CapabilitySet::from_xattr_value(&value).unwrap_err();
    assert!(matches!(err, MetadataError::CapabilityEmpty), "{err:?}");
}

#[test]
fn selinux_label_reads_with_and_without_the_terminator() {
    let text = "u:object_r:vendor_file:s0";
    let with_nul = SelinuxLabel::from_xattr_value(b"u:object_r:vendor_file:s0\0").unwrap();
    let without_nul = SelinuxLabel::from_xattr_value(b"u:object_r:vendor_file:s0").unwrap();
    assert_eq!(with_nul, without_nul);
    assert_eq!(with_nul.as_str(), text);
}

#[test]
fn selinux_label_encodes_with_the_terminator_of_the_policy() {
    let label = SelinuxLabel::from_xattr_value(b"u:object_r:vendor_file:s0").unwrap();
    assert_eq!(
        label.to_xattr_value(NulPolicy::Terminated),
        b"u:object_r:vendor_file:s0\0"
    );
    assert_eq!(
        label.to_xattr_value(NulPolicy::Unterminated),
        b"u:object_r:vendor_file:s0"
    );
    for nul in [NulPolicy::Terminated, NulPolicy::Unterminated] {
        assert_eq!(
            SelinuxLabel::from_xattr_value(&label.to_xattr_value(nul)).unwrap(),
            label
        );
    }
}

#[test]
fn selinux_label_with_an_inner_nul_is_an_error() {
    let err = SelinuxLabel::from_xattr_value(b"u:object_r\0:vendor_file:s0\0").unwrap_err();
    assert!(matches!(err, MetadataError::SelinuxLabelHasNul), "{err:?}");
    let err = SelinuxLabel::from_xattr_value(b"u:object_r:vendor_file:s0\0\0").unwrap_err();
    assert!(matches!(err, MetadataError::SelinuxLabelHasNul), "{err:?}");
}

#[test]
fn selinux_label_must_be_text_and_not_empty() {
    let err = SelinuxLabel::from_xattr_value(&[0xFF, 0xFE]).unwrap_err();
    assert!(
        matches!(err, MetadataError::SelinuxLabelNotUtf8(_)),
        "{err:?}"
    );
    for value in [&b""[..], &b"\0"[..]] {
        let err = SelinuxLabel::from_xattr_value(value).unwrap_err();
        assert!(matches!(err, MetadataError::SelinuxLabelEmpty), "{err:?}");
    }
}

#[test]
fn mode_has_twelve_bits_and_more_is_an_error() {
    assert_eq!(Mode::new(0o7777).unwrap().bits(), 0o7777);
    let err = Mode::new(0o10000).unwrap_err();
    assert!(matches!(
        err,
        MetadataError::ModeOutOfRange { bits: 0o10000 }
    ));
}

#[test]
fn mode_of_an_inode_drops_the_file_type() {
    assert_eq!(Mode::from_inode_mode(0o100_755).bits(), 0o755);
    assert_eq!(Mode::from_inode_mode(0o041_777).bits(), 0o1777);
}

#[test]
fn mode_prints_four_octal_digits() {
    assert_eq!(Mode::new(0o755).unwrap().to_string(), "0755");
    assert_eq!(Mode::new(0o4755).unwrap().to_string(), "4755");
    assert_eq!(Mode::new(0).unwrap().to_string(), "0000");
}

#[test]
fn metadata_reads_the_two_attributes() {
    let xattrs: [(Xattr, &[u8]); 2] = [
        (Xattr::Selinux, b"u:object_r:vendor_cnd_exec:s0\0"),
        (Xattr::Capability, &CND_CAPABILITY_VALUE),
    ];
    let metadata = Metadata::from_inode(0o100_755, 1000, 1000, xattrs).unwrap();
    assert_eq!(metadata.mode.bits(), 0o755);
    assert_eq!((metadata.uid, metadata.gid), (1000, 1000));
    assert_eq!(
        metadata.selinux.as_ref().map(SelinuxLabel::as_str),
        Some("u:object_r:vendor_cnd_exec:s0")
    );
    assert_eq!(metadata.capabilities.bits(), 0x10_0000_1400);
}

#[test]
fn metadata_without_attributes_has_no_label_and_no_capabilities() {
    let metadata = Metadata::from_inode(0o040_755, 0, 2000, []).unwrap();
    assert_eq!(metadata.selinux, None);
    assert!(metadata.capabilities.is_empty());
}

#[test]
fn metadata_returns_an_error_for_an_attribute_that_appears_twice() {
    let label: &[u8] = b"u:object_r:vendor_file:s0";
    let err = Metadata::from_inode(
        0o100_644,
        0,
        0,
        [(Xattr::Selinux, label), (Xattr::Selinux, label)],
    )
    .unwrap_err();
    assert!(matches!(
        err,
        MetadataError::DuplicateXattr {
            xattr: Xattr::Selinux
        }
    ));
    let caps: &[u8] = &CND_CAPABILITY_VALUE;
    let err = Metadata::from_inode(
        0o100_755,
        0,
        0,
        [(Xattr::Capability, caps), (Xattr::Capability, caps)],
    )
    .unwrap_err();
    assert!(matches!(
        err,
        MetadataError::DuplicateXattr {
            xattr: Xattr::Capability
        }
    ));
}

#[test]
fn metadata_returns_an_error_for_a_value_the_model_cannot_represent() {
    let err =
        Metadata::from_inode(0o100_644, 0, 0, [(Xattr::Capability, &[0_u8; 3][..])]).unwrap_err();
    assert!(
        matches!(err, MetadataError::CapabilityValueSize { len: 3 }),
        "{err:?}"
    );
}

fn labeled_metadata_with_capabilities() -> Metadata {
    Metadata {
        mode: Mode::new(0o755).unwrap(),
        uid: 1000,
        gid: 2000,
        selinux: Some(SelinuxLabel::new("u:object_r:vendor_cnd_exec:s0".to_owned()).unwrap()),
        capabilities: [Capability::NetBindService, Capability::NetAdmin]
            .into_iter()
            .collect(),
    }
}

#[test]
fn metadata_attributes_read_back_to_the_same_metadata() {
    let metadata = labeled_metadata_with_capabilities();
    for nul in [NulPolicy::Terminated, NulPolicy::Unterminated] {
        let attributes: Vec<(Xattr, Vec<u8>)> = metadata.xattrs(nul).collect();
        let read_back = Metadata::from_inode(
            0o100_755,
            metadata.uid,
            metadata.gid,
            attributes
                .iter()
                .map(|(xattr, value)| (*xattr, value.as_slice())),
        )
        .unwrap();
        assert_eq!(read_back, metadata, "{nul:?}");
    }
}

#[test]
fn metadata_attributes_use_the_terminator_of_the_policy() {
    let metadata = labeled_metadata_with_capabilities();
    let label = metadata.selinux.as_ref().unwrap();
    let value_of = |nul| {
        metadata
            .xattrs(nul)
            .find_map(|(xattr, value)| (xattr == Xattr::Selinux).then_some(value))
            .unwrap()
    };
    assert_eq!(
        value_of(NulPolicy::Terminated),
        label.to_xattr_value(NulPolicy::Terminated)
    );
    assert_eq!(
        value_of(NulPolicy::Unterminated),
        label.to_xattr_value(NulPolicy::Unterminated)
    );
}

#[test]
fn metadata_attributes_leave_out_what_the_metadata_does_not_have() {
    let mut metadata = labeled_metadata_with_capabilities();
    metadata.capabilities = CapabilitySet::default();
    let xattrs: Vec<Xattr> = metadata
        .xattrs(NulPolicy::Terminated)
        .map(|(xattr, _)| xattr)
        .collect();
    assert_eq!(xattrs, [Xattr::Selinux]);
    metadata.selinux = None;
    assert_eq!(metadata.xattrs(NulPolicy::Terminated).count(), 0);
}

#[test]
fn xattr_is_found_by_the_suffix_after_security() {
    for xattr in Xattr::ALL {
        assert_eq!(
            Xattr::from_security_suffix(xattr.security_suffix().as_bytes()),
            Some(xattr),
            "{xattr}"
        );
    }
}

#[test]
fn security_attributes_outside_the_model_are_not_found() {
    for suffix in [&b"smack64"[..], b"selinux2", b"capabilit", b"", b"SELINUX"] {
        assert_eq!(Xattr::from_security_suffix(suffix), None, "{suffix:?}");
    }
}

#[test]
fn capability_names_build_a_set_and_list_back_in_number_order() {
    let set = CapabilitySet::from_names(["NET_ADMIN", "NET_BIND_SERVICE"]).unwrap();
    assert!(set.contains(Capability::NetAdmin) && set.contains(Capability::NetBindService));
    assert_eq!(
        set.names().collect::<Vec<_>>(),
        ["NET_BIND_SERVICE", "NET_ADMIN"]
    );
    assert_eq!(
        CapabilitySet::from_names([]).unwrap(),
        CapabilitySet::default()
    );
}

#[test]
fn capability_names_return_an_error_for_an_unknown_or_repeated_name() {
    let err = CapabilitySet::from_names(["NET_ADMIN", "CAP_NET_RAW"]).unwrap_err();
    assert!(
        matches!(&err, MetadataError::UnknownCapability(name) if name == "CAP_NET_RAW"),
        "{err:?}"
    );
    let err = CapabilitySet::from_names(["NET_ADMIN", "NET_RAW", "NET_ADMIN"]).unwrap_err();
    assert!(
        matches!(
            err,
            MetadataError::DuplicateCapability(Capability::NetAdmin)
        ),
        "{err:?}"
    );
}

#[test]
fn mode_reads_back_the_four_digits_it_prints() {
    for bits in [0, 0o644, 0o755, 0o4755, 0o7777] {
        let mode = Mode::new(bits).unwrap();
        assert_eq!(mode.to_string().parse::<Mode>().unwrap(), mode);
    }
}

#[test]
fn mode_text_that_is_not_four_octal_digits_is_an_error() {
    for text in ["", "755", "00755", "0758", "+755", "-755", "0x1ed", "07 5"] {
        let err = text.parse::<Mode>().unwrap_err();
        assert!(
            matches!(&err, MetadataError::ModeSpelling(given) if given == text),
            "{text:?}: {err:?}"
        );
    }
}
