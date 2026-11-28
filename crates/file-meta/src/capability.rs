use std::cmp::Ordering;
use std::ops::Range;
use std::str::FromStr;

use crate::MetadataError;

macro_rules! capabilities {
    ($($variant:ident = $number:literal, $name:literal;)+) => {
        /// A Linux capability that a file can grant, as `linux/capability.h` numbers it.
        #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
        pub enum Capability {
            $(
                #[doc = concat!("`CAP_", $name, "`.")]
                $variant,
            )+
        }

        impl Capability {
            /// Every capability, in the order of their numbers.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// The name of the capability without its `CAP_` prefix, such as `CHOWN`.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }

            /// The number of the capability, which is the index of its bit in a capability set.
            #[must_use]
            pub const fn number(self) -> u8 {
                match self {
                    $(Self::$variant => $number,)+
                }
            }
        }
    };
}

capabilities! {
    Chown = 0, "CHOWN";
    DacOverride = 1, "DAC_OVERRIDE";
    DacReadSearch = 2, "DAC_READ_SEARCH";
    Fowner = 3, "FOWNER";
    Fsetid = 4, "FSETID";
    Kill = 5, "KILL";
    Setgid = 6, "SETGID";
    Setuid = 7, "SETUID";
    Setpcap = 8, "SETPCAP";
    LinuxImmutable = 9, "LINUX_IMMUTABLE";
    NetBindService = 10, "NET_BIND_SERVICE";
    NetBroadcast = 11, "NET_BROADCAST";
    NetAdmin = 12, "NET_ADMIN";
    NetRaw = 13, "NET_RAW";
    IpcLock = 14, "IPC_LOCK";
    IpcOwner = 15, "IPC_OWNER";
    SysModule = 16, "SYS_MODULE";
    SysRawio = 17, "SYS_RAWIO";
    SysChroot = 18, "SYS_CHROOT";
    SysPtrace = 19, "SYS_PTRACE";
    SysPacct = 20, "SYS_PACCT";
    SysAdmin = 21, "SYS_ADMIN";
    SysBoot = 22, "SYS_BOOT";
    SysNice = 23, "SYS_NICE";
    SysResource = 24, "SYS_RESOURCE";
    SysTime = 25, "SYS_TIME";
    SysTtyConfig = 26, "SYS_TTY_CONFIG";
    Mknod = 27, "MKNOD";
    Lease = 28, "LEASE";
    AuditWrite = 29, "AUDIT_WRITE";
    AuditControl = 30, "AUDIT_CONTROL";
    Setfcap = 31, "SETFCAP";
    MacOverride = 32, "MAC_OVERRIDE";
    MacAdmin = 33, "MAC_ADMIN";
    Syslog = 34, "SYSLOG";
    WakeAlarm = 35, "WAKE_ALARM";
    BlockSuspend = 36, "BLOCK_SUSPEND";
    AuditRead = 37, "AUDIT_READ";
    Perfmon = 38, "PERFMON";
    Bpf = 39, "BPF";
    CheckpointRestore = 40, "CHECKPOINT_RESTORE";
}

/// Orders capabilities by their numbers.
impl Ord for Capability {
    fn cmp(&self, other: &Self) -> Ordering {
        self.number().cmp(&other.number())
    }
}

impl PartialOrd for Capability {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Capability {
    const fn mask(self) -> u64 {
        1 << self.number()
    }
}

impl FromStr for Capability {
    type Err = MetadataError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|capability| capability.name() == text)
            .ok_or_else(|| MetadataError::UnknownCapability(text.to_owned()))
    }
}

/// A set of Linux capabilities granted by a file, as the bits of their numbers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CapabilitySet(u64);

const VFS_CAP_REVISION_2: u32 = 0x0200_0000;
const VFS_CAP_REVISION_MASK: u32 = 0xFF00_0000;
const VFS_CAP_FLAGS_EFFECTIVE: u32 = 0x0000_0001;
const XATTR_CAPS_SZ_2: usize = 20;
const WORD: usize = 4;
const MAGIC_ETC_WORD: usize = 0;
const PERMITTED_LOW_WORD: usize = 1;
const INHERITABLE_LOW_WORD: usize = 2;
const PERMITTED_HIGH_WORD: usize = 3;
const INHERITABLE_HIGH_WORD: usize = 4;

const fn word_bytes(index: usize) -> Range<usize> {
    index * WORD..(index + 1) * WORD
}

impl CapabilitySet {
    /// The set of the capabilities whose bits are set in `bits`.
    ///
    /// # Errors
    ///
    /// Fails when `bits` sets a bit that none of the capabilities uses.
    pub fn from_bits(bits: u64) -> Result<Self, MetadataError> {
        let known: Self = Capability::ALL.iter().copied().collect();
        if bits & !known.0 == 0 {
            Ok(Self(bits))
        } else {
            Err(MetadataError::UnknownCapabilityBits { bits })
        }
    }

    /// The set as a mask with the bit of each capability set.
    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether `capability` is in the set.
    #[must_use]
    pub const fn contains(self, capability: Capability) -> bool {
        self.0 & capability.mask() != 0
    }

    /// The set of the capabilities in `names`, spelled as the kernel spells them, such as `CHOWN`.
    ///
    /// # Errors
    ///
    /// Fails for an unknown name or a name given twice.
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<Self, MetadataError> {
        let mut set = Self::default();
        for name in names {
            let capability: Capability = name.parse()?;
            if set.contains(capability) {
                return Err(MetadataError::DuplicateCapability(capability));
            }
            set.0 |= capability.mask();
        }
        Ok(set)
    }

    /// The capabilities of the set, in the order of their numbers.
    pub fn iter(self) -> impl Iterator<Item = Capability> {
        Capability::ALL
            .iter()
            .copied()
            .filter(move |capability| self.contains(*capability))
    }

    /// The names of the capabilities of the set, in the order of their numbers.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        self.iter().map(Capability::name)
    }

    /// The value of the `security.capability` attribute that grants the set: revision 2, effective,
    /// with the set as permitted and nothing inheritable.
    #[must_use]
    pub fn to_xattr_value(self) -> [u8; XATTR_CAPS_SZ_2] {
        let bits = self.0.to_le_bytes();
        let mut value = [0; XATTR_CAPS_SZ_2];
        value[word_bytes(MAGIC_ETC_WORD)]
            .copy_from_slice(&(VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE).to_le_bytes());
        value[word_bytes(PERMITTED_LOW_WORD)].copy_from_slice(&bits[..WORD]);
        value[word_bytes(PERMITTED_HIGH_WORD)].copy_from_slice(&bits[WORD..]);
        value
    }

    /// Reads the capabilities in a `security.capability` value of revision 2.
    ///
    /// # Errors
    ///
    /// Fails when `value` is not 20 bytes long, has another revision, has other flags than the
    /// effective flag, sets inheritable capabilities or unknown bits, or does not set a capability.
    pub fn from_xattr_value(value: &[u8]) -> Result<Self, MetadataError> {
        let value: &[u8; XATTR_CAPS_SZ_2] = value
            .try_into()
            .map_err(|_| MetadataError::CapabilityValueSize { len: value.len() })?;
        let word = |index: usize| {
            u32::from_le_bytes(std::array::from_fn(|byte| value[word_bytes(index)][byte]))
        };
        let magic_etc = word(MAGIC_ETC_WORD);
        if magic_etc & VFS_CAP_REVISION_MASK != VFS_CAP_REVISION_2 {
            return Err(MetadataError::CapabilityRevision { magic_etc });
        }
        if magic_etc & !VFS_CAP_REVISION_MASK != VFS_CAP_FLAGS_EFFECTIVE {
            return Err(MetadataError::CapabilityFlags { magic_etc });
        }
        let inheritable =
            (u64::from(word(INHERITABLE_HIGH_WORD)) << 32) | u64::from(word(INHERITABLE_LOW_WORD));
        if inheritable != 0 {
            return Err(MetadataError::CapabilityInheritable { inheritable });
        }
        let permitted =
            (u64::from(word(PERMITTED_HIGH_WORD)) << 32) | u64::from(word(PERMITTED_LOW_WORD));
        let set = Self::from_bits(permitted)?;
        if set.is_empty() {
            return Err(MetadataError::CapabilityEmpty);
        }
        Ok(set)
    }
}

impl FromIterator<Capability> for CapabilitySet {
    fn from_iter<I: IntoIterator<Item = Capability>>(capabilities: I) -> Self {
        Self(
            capabilities
                .into_iter()
                .fold(0, |bits, capability| bits | capability.mask()),
        )
    }
}
