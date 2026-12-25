//! This phone as one of the user's devices (step E of `docs/mobile.md`,
//! design in `docs/phone-sync.md`): its device key and name, becoming one of
//! the user's devices by scanning a computer's QR code ([`pairing`]), and
//! the conversation's side on the phone ([`side`]).
//!
//! The device key is made here ([`new_device_key`]); the app keeps it
//! wrapped by an Android Keystore key, or in the iPhone's Keychain, and hands
//! it back at each start ([`PhoneDevice::new`]). It names the phone to the
//! user's computers, as a computer's key in its system credential store does.
//!
//! A conversation runs on the thread that asks for it, one at a time; the
//! app answers what it asks through [`ConversationUi`], which may block
//! (the code compare waits for the user).

mod auto;
#[cfg(test)]
mod auto_tests;
mod history;
#[cfg(test)]
mod history_tests;
mod losses;
#[cfg(test)]
mod losses_tests;
mod lost;
#[cfg(test)]
mod lost_tests;
mod pairing;
mod recovery;
#[cfg(test)]
mod recovery_tests;
mod side;
mod start_over;
#[cfg(test)]
mod start_over_tests;
mod sync;
#[cfg(test)]
mod sync_tests;
#[cfg(test)]
mod tests;

use std::net::{Shutdown, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64ct::{Base64, Encoding};
use sshkm_core::p2p::Identity;
use sshkm_core::p2p::conversation::PairingFailure;
use sshkm_core::p2p::protocol::clean_name;
use sshkm_core::{ErrorCode, SecretString};
use zeroize::Zeroizing;

pub use self::auto::{AutoNext, AutoNote, DeviceWaits};
pub use self::losses::{DeviceKnown, KeyNote, LossAnswer, LossQuestion};
pub use self::lost::{LossAhead, LostDevice, LostKey, RemovedDevice};
pub use self::pairing::{CodeKind, LocalNetwork, ScannedCode, read_code};
pub use self::start_over::{OnlyHere, OnlyHereKind};
pub use self::sync::{
    ConflictField, Counts, FoundDevice, FoundService, HostConflict, MyDevice, Retirement,
    RiskyEnvironment, RiskyHost, RiskyVariable, SyncChoices, SyncEnd, SyncReport, SyncReview,
    SyncUi, ThereReport, VaultItem, VaultItemConflict, VaultItemKind, VaultNotSynced,
};
use crate::{CoreError, HostStore, PhoneVault};

/// The name a phone goes by when the app gives none.
const FALLBACK_NAME: &str = "Phone";

/// A new device key for this phone: 64 bytes (the private and the public
/// key), for the app to put away at once and wipe.
#[uniffi::export]
pub fn new_device_key() -> Result<Vec<u8>, CoreError> {
    let secret = Identity::generate()?.to_secret();
    let bytes = Zeroizing::new(
        Base64::decode_vec(sshkm_core::ExposeSecret::expose_secret(&secret))
            .map_err(|_| failed(ErrorCode::Io, "a device key that isn't base64"))?,
    );
    Ok(bytes.to_vec())
}

/// Where a conversation is, as the phone shows it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Step {
    /// Connecting, the handshake, the other's `Hello`.
    Connecting,
    /// Both users compare `code`; this one hasn't answered yet.
    Compare { code: String },
    /// This user said the codes match; the other hasn't answered yet.
    Waiting { code: String },
    /// The computer's user confirms with Touch ID or the master password.
    Approving,
    /// This phone gives its vault to the computer: its user confirms with
    /// the fingerprint or the master password ([`ConversationUi::authorization`]);
    /// `wrong` once one that didn't check out came.
    Authorize { wrong: bool },
    /// The vault comes: bytes so far, and in all.
    Transfer { done: u64, total: u64 },
}

/// The user's answer to the code compare, as the app gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Answer {
    /// The codes match.
    Matches,
    /// The codes differ.
    Differs,
    /// No answer yet.
    NotYet,
    /// The user cancelled.
    Cancel,
}

/// What the app answers in a conversation; called on the conversation's
/// thread, and may block there.
#[uniffi::export(with_foreign)]
pub trait ConversationUi: Send + Sync {
    /// Shows where the conversation is; `peer` once the computer said who
    /// it is: the name this vault keeps for it, or the one it gave.
    fn show(&self, peer: Option<String>, step: Step);
    /// The user's answer to the code compare, if one comes within
    /// `wait_ms`.
    fn answer(&self, wait_ms: u32) -> Answer;
    /// Whether the user allows this phone, which has the computer's vault
    /// already, to become one of their devices with `computer`, which shows
    /// `code`.
    fn allow_added(&self, computer: String, code: String) -> bool;
    /// The user's yes to giving this phone's vault, if one comes within
    /// `wait_ms`: what the fingerprint released, or the master password.
    /// The core checks it; a plain yes doesn't count.
    fn authorization(&self, wait_ms: u32) -> Authorization;
}

/// What the user gave to confirm giving this phone's vault.
#[derive(uniffi::Enum)]
pub enum Authorization {
    /// No answer yet.
    NotYet,
    /// The user doesn't give it.
    Cancel,
    /// The key of the vault's fingerprint slot (`slot_id`), which Keystore
    /// released after the fingerprint.
    DeviceKey { slot_id: String, key: Vec<u8> },
    /// The master password.
    MasterPassword { password: String },
}

impl std::fmt::Debug for Authorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotYet => "NotYet",
            Self::Cancel => "Cancel",
            Self::DeviceKey { .. } => "DeviceKey",
            Self::MasterPassword { .. } => "MasterPassword",
        })
    }
}

/// Why a conversation ended without what it was for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Failure {
    /// The code's port refused or closed the connection: the code was used
    /// (maybe by someone else) or closed. Show a new one on the computer.
    CodeClosed,
    /// No answer from the computer: not on this Wi-Fi, or the phone may not
    /// reach the local network.
    NotReached,
    /// Someone other than the computer that showed the code answered.
    WrongComputer,
    /// Another conversation is going on here.
    Busy,
    /// This user said the codes differ.
    Declined,
    /// The computer's user said the codes differ, or turned it down.
    PeerDeclined,
    Cancelled,
    /// The other device hung up: it is busy with another conversation, or
    /// it turned this phone away.
    PeerLeft,
    TimedOut,
    /// The vault on this phone is locked, or one that came waits for its
    /// master password.
    VaultLocked,
    /// The computer runs a version that pairs differently.
    Version,
    /// The computer sent something this version doesn't know.
    Unsupported,
    Broken,
    /// What came could not be kept.
    NotSaved,
    /// The computer has another vault: two vaults are never merged.
    OtherVault,
    /// This phone isn't one of the user's devices (any more: it was
    /// removed, or has a new device key), or the other device isn't.
    NotOwn,
    /// The code is a new computer's (a join code), which gets the vault
    /// from a phone, not one that adds this phone.
    JoinCode,
    /// The code adds a phone to a computer ("Add a phone"), not a new
    /// computer's, which this phone would give the vault.
    AddCode,
    /// One of the two is said to be lost: this phone's user answers first
    /// ([`PhoneDevice::loss_questions`]).
    LossAsked,
    /// The same, and the other device's user answers there.
    PeerLossAsked,
    /// The vault here is under another recovery key than there, and the
    /// other device's version can't sync its entries then.
    OldRecoveryKey,
    /// The vault here would go to a new computer, but the user hasn't saved
    /// its recovery key yet ([`PhoneVault::is_recovery_key_unsaved`]).
    RecoveryKeyUnsaved,
}

impl From<PairingFailure> for Failure {
    fn from(failure: PairingFailure) -> Self {
        match failure {
            PairingFailure::Unreachable => Self::NotReached,
            PairingFailure::Declined => Self::Declined,
            PairingFailure::PeerDeclined | PairingFailure::Refused | PairingFailure::Turned => {
                Self::PeerDeclined
            }
            // An automatic sync turned away, by either side, before
            // anything is written: nothing to tell this phone's user, as
            // when a sync is called off. The row of a device that turns
            // them away says so ([`AutoNote::Off`]).
            PairingFailure::Cancelled | PairingFailure::AutoOff => Self::Cancelled,
            PairingFailure::PeerLeft => Self::PeerLeft,
            PairingFailure::TimedOut => Self::TimedOut,
            PairingFailure::VaultLocked => Self::VaultLocked,
            PairingFailure::Version => Self::Version,
            PairingFailure::Unsupported | PairingFailure::PeerUnsupported => Self::Unsupported,
            PairingFailure::Broken => Self::Broken,
            PairingFailure::NotSaved => Self::NotSaved,
            PairingFailure::OtherVault => Self::OtherVault,
            PairingFailure::NotOwn => Self::NotOwn,
            PairingFailure::LossAsked => Self::LossAsked,
            PairingFailure::PeerLossAsked => Self::PeerLossAsked,
            PairingFailure::OldRecoveryKey => Self::OldRecoveryKey,
        }
    }
}

/// How pairing with a computer ended.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PairingEnd {
    /// The vault came from `computer`; it waits in memory for this phone's
    /// master password ([`PhoneVault::received`]).
    Received {
        computer: String,
    },
    /// This phone had the vault already, and is one of the user's devices
    /// with `computer` now.
    Added {
        computer: String,
    },
    Failed {
        reason: Failure,
    },
}

/// This phone, as one of the user's devices.
#[derive(uniffi::Object)]
pub struct PhoneDevice {
    identity: Identity,
    name: Mutex<String>,
    /// The app's private folder for what sync keeps (`sync/`).
    folder: PathBuf,
    vault: Arc<PhoneVault>,
    /// The host blocks and server keys the phone carries, which the
    /// terminal reads too.
    hosts: Arc<HostStore>,
    /// A conversation is going on.
    busy: AtomicBool,
    /// The connection of the conversation going on, to hang up when the
    /// user cancels.
    socket: Mutex<Option<TcpStream>>,
    /// The user cancelled the conversation going on.
    cancelled: AtomicBool,
    /// The port the phone listens on for the user's devices, while it does.
    listening: Mutex<Option<sync::Listening>>,
    /// The connections there in their first steps.
    pending: Arc<Mutex<sync::Pending>>,
    /// The sync going on, for the values the user asks to see.
    current: Mutex<Option<sync::Current>>,
    /// Automatic syncs: the switch, the schedule and how they went.
    auto: auto::Auto,
    /// Held while the list of what is left to do about lost devices
    /// changes; taken before the vault, never after it.
    leaving: Mutex<()>,
}

impl std::fmt::Debug for PhoneDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PhoneDevice")
            .field("key", &self.identity.public())
            .finish_non_exhaustive()
    }
}

#[uniffi::export]
impl PhoneDevice {
    /// This phone with its device key (`device_key`, as [`new_device_key`]
    /// made it; wiped here), named `name` (the phone's own device name),
    /// keeping what sync needs in `folder`, with `vault` and the carried
    /// `hosts`.
    #[uniffi::constructor]
    pub fn new(
        folder: String,
        device_key: Vec<u8>,
        name: &str,
        vault: Arc<PhoneVault>,
        hosts: Arc<HostStore>,
    ) -> Result<Arc<Self>, CoreError> {
        let device_key = Zeroizing::new(device_key);
        let secret = SecretString::from(Base64::encode_string(&device_key));
        let identity = Identity::from_secret(&secret)?;
        Ok(Arc::new(Self {
            identity,
            name: Mutex::new(phone_name(name)),
            folder: PathBuf::from(folder),
            vault,
            hosts,
            busy: AtomicBool::new(false),
            socket: Mutex::new(None),
            cancelled: AtomicBool::new(false),
            listening: Mutex::new(None),
            pending: Arc::default(),
            current: Mutex::new(None),
            auto: auto::Auto::new(),
            leaving: Mutex::new(()),
        }))
    }

    /// This phone's device key, public half, in standard base64.
    pub fn key(&self) -> String {
        self.identity.public().to_string()
    }

    /// The name this phone goes by on the user's other devices.
    pub fn name(&self) -> String {
        crate::vault::lock(&self.name).clone()
    }

    /// Cancels the conversation going on, if one is: it ends `Cancelled`,
    /// whatever it was waiting for.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Some(socket) = crate::vault::lock(&self.socket).as_ref() {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }

    /// Renames this phone; a name with nothing printable keeps the old one.
    /// While the vault is open and this phone is one of the user's devices,
    /// its record there gets the name too, and the next sync tells the
    /// others.
    pub fn set_name(&self, name: &str) {
        let name = clean_name(name);
        if name.is_empty() {
            return;
        }
        crate::vault::lock(&self.name).clone_from(&name);
        let me = self.identity.public();
        // Best effort: this phone goes by the name anyway.
        let _ = self.vault.change_when(|vault| {
            // One that was removed isn't added again by a new name.
            let renamed = vault.is_own_device(&me) && vault.add_own_phone(&me, &name)?;
            Ok(((), renamed))
        });
    }
}

impl PhoneDevice {
    /// The one conversation at a time: `None` while another goes on.
    fn turn(&self) -> Option<Turn<'_>> {
        // Lazily: a `Turn` made and dropped would give the turn back.
        (!self.busy.swap(true, Ordering::SeqCst)).then(|| {
            self.cancelled.store(false, Ordering::SeqCst);
            Turn(self)
        })
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Keeps the conversation's connection, for [`Self::cancel`] to hang up.
    fn hold(&self, stream: &TcpStream) {
        *crate::vault::lock(&self.socket) = stream.try_clone().ok();
        // Cancelled while connecting: hang up now.
        if self.is_cancelled() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

/// The conversation's turn, given back when dropped, with its connection.
struct Turn<'a>(&'a PhoneDevice);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        crate::vault::lock(&self.0.socket).take();
        self.0.busy.store(false, Ordering::SeqCst);
    }
}

/// `name` as a device name, or [`FALLBACK_NAME`].
fn phone_name(name: &str) -> String {
    let name = clean_name(name);
    if name.is_empty() {
        FALLBACK_NAME.to_owned()
    } else {
        name
    }
}

fn failed(code: ErrorCode, detail: &str) -> CoreError {
    CoreError::Failed {
        code,
        detail: detail.to_owned(),
    }
}
