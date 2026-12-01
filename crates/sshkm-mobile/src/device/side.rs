//! The conversation's [`Side`] on the phone: the user through the app's
//! [`ConversationUi`], and the device through the phone's vault.
//!
//! [`Side`]: sshkm_core::p2p::conversation::Side

use std::sync::Mutex;
use std::time::Duration;

use sshkm_core::SecretString;
use sshkm_core::p2p::PeerKey;
use sshkm_core::p2p::conversation::{
    Device, PairingFailure, PairingPhase, Stored, SyncStore, User,
};
use sshkm_core::p2p::protocol::{EntrySync, Intent, Item, SecretText, VaultState};
use sshkm_core::vault::Vault;
use sshkm_core::vault::sync::ENTRY_SYNC_VERSION;
use zeroize::Zeroizing;

use super::{Answer, ConversationUi, PhoneDevice, Step};
use crate::vault::lock;

/// What a conversation is for, on the phone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// Being added by the computer whose QR code the phone scanned.
    Added,
}

/// The phone's side of one conversation.
pub(crate) struct PhoneSide<'a> {
    device: &'a PhoneDevice,
    ui: &'a dyn ConversationUi,
    purpose: Purpose,
    /// The computer, by the name shown for it.
    peer: Mutex<Option<String>>,
    /// The code both users compared, for the confirmation after it.
    code: Mutex<Option<String>>,
}

impl<'a> PhoneSide<'a> {
    /// The side of a phone being added by the computer that showed the code.
    pub(crate) fn adding(device: &'a PhoneDevice, ui: &'a dyn ConversationUi) -> Self {
        Self {
            device,
            ui,
            purpose: Purpose::Added,
            peer: Mutex::new(None),
            code: Mutex::new(None),
        }
    }

    /// The computer, by the name shown for it, once it said who it is.
    pub(crate) fn peer(&self) -> Option<String> {
        lock(&self.peer).clone()
    }

    /// Reads the open vault: `None` while it is locked or missing.
    fn read<T>(&self, work: impl FnOnce(&Vault) -> T) -> Option<T> {
        self.device.vault.read(|vault| Ok(work(vault))).ok()
    }
}

impl User for PhoneSide<'_> {
    fn show(&self, peer: Option<&str>, phase: &PairingPhase) {
        if let Some(peer) = peer {
            *lock(&self.peer) = Some(peer.to_owned());
        }
        let step = match phase {
            PairingPhase::Connecting => Step::Connecting,
            PairingPhase::Compare { code } => {
                *lock(&self.code) = Some(code.clone());
                Step::Compare { code: code.clone() }
            }
            PairingPhase::Waiting { code } => Step::Waiting { code: code.clone() },
            PairingPhase::Approving => Step::Approving,
            PairingPhase::Transfer { done, total } => Step::Transfer {
                done: *done,
                total: *total,
            },
            // How it ended goes back to the app as the call's result.
            _ => return,
        };
        self.ui.show(self.peer(), step);
    }

    fn answer(&self, wait: Duration) -> Result<Option<bool>, PairingFailure> {
        let wait = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX);
        match self.ui.answer(wait) {
            Answer::Matches => Ok(Some(true)),
            Answer::Differs => Ok(Some(false)),
            Answer::NotYet => Ok(None),
            Answer::Cancel => Err(PairingFailure::Cancelled),
        }
    }

    fn allow_added(&self) -> bool {
        self.ui.allow_added(
            self.peer().unwrap_or_default(),
            lock(&self.code).clone().unwrap_or_default(),
        )
    }
}

impl Device for PhoneSide<'_> {
    fn name(&self) -> String {
        self.device.name()
    }

    fn knows(&self, peer: PeerKey) -> Result<Option<String>, PairingFailure> {
        Ok(self.read(|vault| vault.known_name(&peer)).flatten())
    }

    fn save(&self, _peer: PeerKey, _name: &str) -> Result<(), PairingFailure> {
        // The phone pairs only as one of the user's devices: no contacts.
        Err(PairingFailure::Unsupported)
    }

    fn store(&self, _item: &Item) -> Result<Stored, PairingFailure> {
        Err(PairingFailure::Unsupported)
    }

    fn takes(&self, intent: Option<Intent>) -> Result<(), PairingFailure> {
        match (self.purpose, intent) {
            (Purpose::Added, Some(Intent::AddDevice)) => Ok(()),
            _ => Err(PairingFailure::Unsupported),
        }
    }

    fn vault(&self, hash: &[u8], initiator: bool) -> Option<VaultState> {
        let vault = &self.device.vault;
        if let Some(proof) = self.read(|vault| {
            vault
                .own_key()
                .map(|key| key.proof(hash, initiator))
                .unwrap_or_default()
        }) {
            return Some(VaultState::Open { proof });
        }
        // One here but locked, or one that came and waits for its master
        // password: not another one on top.
        let here = vault
            .info()
            .is_ok_and(|info| info.status != crate::VaultStatus::Missing);
        Some(if here || vault.has_received() {
            VaultState::Locked
        } else {
            VaultState::Missing
        })
    }

    fn same_vault(&self, hash: &[u8], initiator: bool, proof: &str) -> bool {
        self.read(|vault| {
            vault
                .own_key()
                .is_some_and(|key| key.verify(hash, initiator, proof))
        })
        .unwrap_or(false)
    }

    fn is_own(&self, peer: PeerKey) -> bool {
        self.read(|vault| vault.is_own_device(&peer))
            .unwrap_or(false)
    }

    fn removed(&self, peer: PeerKey) -> bool {
        self.read(|vault| vault.is_removed_device(&peer))
            .unwrap_or(true)
    }

    fn entry_sync(&self) -> Option<EntrySync> {
        self.read(|_| EntrySync::On {
            version: ENTRY_SYNC_VERSION,
        })
    }

    fn add_device(&self, peer: PeerKey, name: &str) -> Result<(), PairingFailure> {
        let me = self.device.identity.public();
        let my_name = self.device.name();
        self.device
            .vault
            .change(|vault| {
                let mine = vault.add_own_phone(&me, &my_name)?;
                Ok(vault.add_own_device(&peer, name)? || mine)
            })
            .map(drop)
            .map_err(|_| PairingFailure::NotSaved)
    }

    fn take_vault(
        &self,
        file: Zeroizing<Vec<u8>>,
        secret: SecretText,
    ) -> Result<(), PairingFailure> {
        // Checked already by the conversation (`check_moved`); kept in
        // memory until this phone's master password is set.
        let secret = SecretString::from(secret.expose().to_owned());
        self.device
            .vault
            .receive_from(file, secret, self.peer())
            .map_err(|_| PairingFailure::NotSaved)
    }
}

impl SyncStore for PhoneSide<'_> {
    fn unasked(&self) -> Result<Vec<(i64, u32)>, PairingFailure> {
        // Only a sync asks, and the phone's sync isn't here yet.
        Err(PairingFailure::NotOwn)
    }
}
