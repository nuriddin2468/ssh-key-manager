//! Adding one of the user's devices, after both users said the codes match
//! (see [`conversation`]).
//!
//! The side that connected has the vault. Its user confirms with Touch ID
//! or the master password ([`User::authorized`]: only the app's check of
//! either says so, never the page's yes to the code), and says so
//! ([`Message::Added`]). If the other computer has no vault yet, the first
//! records both computers as the user's devices before it says so, the
//! vault file follows in parts, then its secret. The other computer checks
//! the file here ([`check_moved`]: within bounds, and opened by the secret)
//! before its side keeps both, in memory until its user sets a master
//! password of its own.
//!
//! If the other computer has the same vault already (a synced folder; the
//! two tell that by the key own devices share, which is in the file, see
//! [`crate::p2p::own`]), its user confirms too, in a system dialog
//! ([`User::allow_added`]), while the first confirms; a computer the user
//! removed from their devices is turned away there ([`Device::removed`]).
//! Then each records both, the first only once the other did.
//!
//! [`conversation`]: super::conversation
//! [`User::authorized`]: super::User::authorized
//! [`User::allow_added`]: super::User::allow_added
//! [`Device::removed`]: super::Device::removed

use std::time::Instant;

use super::sync::{OnKey, SyncState};
use super::transfer::STEP_TIMEOUT;
use super::{ANSWER_TIMEOUT, POLL, PairingFailure, PairingPhase, Side, VaultHere, broken};
use crate::SecretString;
use crate::p2p::connection::Connection;
use crate::p2p::protocol::SecretText;
use crate::p2p::{Message, PeerKey, Session};
use crate::vault::MAX_DATABASE_SIZE;
use crate::vault::sync::check_moved;

/// The rest of the conversation: giving (the side that connected) or
/// being given (the other). With `joins`, the vault goes over.
pub fn add(
    session: &mut Session<impl Connection>,
    side: &impl Side,
    peer: PeerKey,
    name: &str,
    joins: bool,
) -> PairingPhase {
    let result = if session.is_initiator() {
        give(session, side, peer, name, joins)
    } else {
        take(session, side, peer, name, joins)
    };
    result.unwrap_or_else(|reason| PairingPhase::Failed { reason })
}

fn give(
    session: &mut Session<impl Connection>,
    side: &impl Side,
    peer: PeerKey,
    name: &str,
    joins: bool,
) -> Result<PairingPhase, PairingFailure> {
    side.show(None, &PairingPhase::Authorize { vault: joins });
    if let Err(reason) = wait_for_authorization(session, side) {
        let _ = session.send(&Message::Confirm { matched: false });
        return Err(reason);
    }
    // The vault a new computer gets lists both; one that has it records
    // both itself, and this one follows once it did.
    if joins {
        side.add_device(peer, name)?;
    }
    session
        .send(&Message::Added)
        .map_err(|_| PairingFailure::Broken)?;
    if joins {
        let (file, secret) = side.share_vault()?;
        let total = u64::try_from(file.len()).unwrap_or(u64::MAX);
        side.show(None, &PairingPhase::Transfer { done: 0, total });
        let _ = session.stream().set_write_timeout(Some(STEP_TIMEOUT));
        session
            .send_bytes(&file, &mut |done, total| {
                side.show(None, &PairingPhase::Transfer { done, total });
            })
            .map_err(broken)?;
        session
            .send(&Message::Secret { key: secret })
            .map_err(broken)?;
    }
    // The other user may still be answering the system dialog.
    let wait = if joins {
        STEP_TIMEOUT
    } else {
        ANSWER_TIMEOUT + STEP_TIMEOUT
    };
    let _ = session.stream().set_read_timeout(Some(wait));
    match session.recv().map_err(broken)? {
        Message::Received { saved: true } => {
            if joins {
                note_key(side, peer);
            } else {
                side.add_device(peer, name)?;
            }
            Ok(PairingPhase::Added { vault: joins })
        }
        Message::Received { saved: false } => Err(PairingFailure::NotSaved),
        Message::Confirm { matched: false } => Err(PairingFailure::PeerDeclined),
        _ => Err(PairingFailure::Broken),
    }
}

/// Notes that `peer` got this side's vault, and with it the key own devices
/// share now and the recovery key, as far as it can: until their first sync
/// it would look like one that missed them.
fn note_key(side: &impl Side, peer: PeerKey) {
    let Some(VaultHere::Open(keys)) = side.vault() else {
        return;
    };
    if let Some(key) = keys.first()
        && let Ok(local) = side.sync_load(peer)
    {
        let state = SyncState {
            own_key: Some(OnKey::new(key.name())),
            recovery: side.losses().ok().and_then(|told| told.recovery),
            ..local.state
        };
        let _ = side.sync_keep(peer, &state);
    }
}

/// Waits for this user to confirm with Touch ID / Windows Hello or the
/// master password ([`super::User::authorized`]); a yes or no meant for
/// the code doesn't count. Meanwhile the other side only ever says no (its
/// user turned it down), or hangs up.
fn wait_for_authorization(
    session: &mut Session<impl Connection>,
    side: &impl Side,
) -> Result<(), PairingFailure> {
    let started = Instant::now();
    loop {
        if side.authorized(POLL)? {
            return Ok(());
        }
        if session
            .stream()
            .waiting()
            .map_err(|_| PairingFailure::Broken)?
        {
            return Err(match session.recv() {
                Ok(Message::Confirm { matched: false }) => PairingFailure::PeerDeclined,
                _ => PairingFailure::PeerLeft,
            });
        }
        if started.elapsed() > ANSWER_TIMEOUT {
            return Err(PairingFailure::TimedOut);
        }
    }
}

fn take(
    session: &mut Session<impl Connection>,
    side: &impl Side,
    peer: PeerKey,
    name: &str,
    joins: bool,
) -> Result<PairingPhase, PairingFailure> {
    // With the vault here already, this computer becomes one of the user's
    // devices only on its own user's yes in a system dialog (the code they
    // compared is the page's word), and never with a computer the user
    // removed from them.
    if !joins {
        let refused = if side.removed(peer) {
            Some(PairingFailure::NotOwn)
        } else if side.allow_added() {
            None
        } else {
            Some(PairingFailure::Cancelled)
        };
        if let Some(reason) = refused {
            let _ = session.send(&Message::Confirm { matched: false });
            return Err(reason);
        }
    }
    side.show(None, &PairingPhase::Approving);
    let _ = session
        .stream()
        .set_read_timeout(Some(ANSWER_TIMEOUT + STEP_TIMEOUT));
    match session.recv().map_err(broken)? {
        Message::Added => {}
        Message::Confirm { matched: false } => return Err(PairingFailure::PeerDeclined),
        _ => return Err(PairingFailure::Broken),
    }
    let _ = session.stream().set_read_timeout(Some(STEP_TIMEOUT));
    let saved = if joins {
        let file = session
            .recv_bytes(MAX_DATABASE_SIZE, &mut |done, total| {
                side.show(None, &PairingPhase::Transfer { done, total });
            })
            .map_err(broken)?;
        let Message::Secret { key } = session.recv().map_err(broken)? else {
            return Err(PairingFailure::Broken);
        };
        moved(&file, &key)
            .and_then(|()| side.take_vault(peer, file, key))
            .map(|()| PairingPhase::SetMaster)
    } else {
        side.add_device(peer, name)
            .map(|()| PairingPhase::Added { vault: false })
    };
    let _ = session.send(&Message::Received {
        saved: saved.is_ok(),
    });
    saved
}

/// Checks the vault another of the user's computers sent before the side
/// keeps it ([`check_moved`]): within bounds, and opened by `secret`. One
/// sent compressed comes from an older version, which the other computer
/// needs to update.
fn moved(file: &[u8], secret: &SecretText) -> Result<(), PairingFailure> {
    let secret = SecretString::from(secret.expose().to_owned());
    check_moved(file, &secret).map_err(|error| match error {
        crate::Error::Unsupported(_) => PairingFailure::Version,
        _ => PairingFailure::NotSaved,
    })
}

#[cfg(test)]
mod tests {
    use super::super::Purpose;
    use secrecy::ExposeSecret;

    use super::super::script::{Script, Vault, codes, talk};
    use super::*;

    fn failed(reason: PairingFailure) -> PairingPhase {
        PairingPhase::Failed { reason }
    }

    /// The computer with the vault: its user says the codes match, then
    /// confirms with Touch ID or the master password (`yes`), or cancels.
    fn giver(yes: bool) -> Script {
        let mut side = Script::giving("MacBook");
        side.authorizes = yes;
        side
    }

    fn newcomer() -> Script {
        let mut side = Script::new("ThinkPad", Some(true));
        side.vault = Vault::Missing;
        side
    }

    #[test]
    fn a_new_computer_gets_the_vault_and_its_secret() {
        let ((left_end, left), (right_end, right)) =
            talk(giver(true), newcomer(), Purpose::AddDevice);
        assert_eq!(left_end, PairingPhase::Added { vault: true });
        assert_eq!(right_end, PairingPhase::SetMaster);
        // The vault file, and the secret that opens it.
        let (file, secret) = right.taken.lock().unwrap().clone().unwrap();
        let shared = left.real_vault().share_secret();
        assert_eq!(secret, shared.expose_secret());
        let folder = tempfile::tempdir().unwrap();
        let joined = crate::vault::Vault::join(
            &crate::vault::VaultPaths::new(folder.path().join("vault.kdbx")),
            &file,
            &shared,
            &SecretString::from("master of the new one"),
        )
        .unwrap();
        assert!(joined.entries().iter().any(|entry| entry.title == "Mail"));
        assert_eq!(*left.added.lock().unwrap(), ["ThinkPad"]);
        // The code was compared on both, and nobody became a contact.
        assert_eq!(codes(&left).len(), 1);
        assert_eq!(codes(&left), codes(&right));
        assert_eq!(
            left.saved.lock().unwrap().len() + right.saved.lock().unwrap().len(),
            0
        );
        let shown = left.shown.lock().unwrap();
        assert!(
            shown
                .iter()
                .any(|(_, phase)| *phase == PairingPhase::Authorize { vault: true })
        );
    }

    #[test]
    fn a_file_that_is_no_vault_is_never_kept() {
        // A giver without a real vault sends bytes that open nothing
        // (`script::VAULT_FILE`).
        let mut giver = Script::new("MacBook", Some(true));
        giver.vault = Vault::Open("the secret");
        let ((left_end, _), (right_end, right)) = talk(giver, newcomer(), Purpose::AddDevice);
        assert_eq!(right_end, failed(PairingFailure::NotSaved));
        assert_eq!(left_end, failed(PairingFailure::NotSaved));
        assert_eq!(*right.taken.lock().unwrap(), None);
    }

    #[test]
    fn a_vault_sent_compressed_needs_the_new_version_there() {
        let mut giver = giver(true);
        giver.sends_compressed = true;
        let ((left_end, _), (right_end, right)) = talk(giver, newcomer(), Purpose::AddDevice);
        assert_eq!(right_end, failed(PairingFailure::Version));
        assert_eq!(left_end, failed(PairingFailure::NotSaved));
        assert_eq!(*right.taken.lock().unwrap(), None);
    }

    #[test]
    fn computers_with_the_same_vault_record_each_other() {
        let mut other = Script::new("iMac", Some(true));
        other.vault = Vault::Open("the secret");
        // Contacts already: the code is compared all the same.
        other.knows = true;
        let mut left = giver(true);
        left.knows = true;
        let ((left_end, left), (right_end, right)) = talk(left, other, Purpose::AddDevice);
        let added = PairingPhase::Added { vault: false };
        assert_eq!((left_end, right_end), (added.clone(), added));
        assert_eq!(*left.added.lock().unwrap(), ["iMac"]);
        assert_eq!(*right.added.lock().unwrap(), ["MacBook"]);
        assert_eq!(*right.taken.lock().unwrap(), None);
        assert_eq!(codes(&left).len(), 1);
        // The computer added confirmed in its system dialog.
        assert_eq!(*right.asked_added.lock().unwrap(), 1);
        assert_eq!(*left.asked_added.lock().unwrap(), 0);
    }

    /// A computer with the vault already: the page's yes to the code is not
    /// enough there either.
    fn same_vault() -> Script {
        let mut other = Script::new("iMac", Some(true));
        other.vault = Vault::Open("the secret");
        other
    }

    #[test]
    fn a_computer_with_the_vault_is_added_only_on_its_own_users_yes() {
        let mut other = same_vault();
        other.allows_added = false;
        let ((left_end, left), (right_end, right)) = talk(giver(true), other, Purpose::AddDevice);
        assert_eq!(right_end, failed(PairingFailure::Cancelled));
        assert!(matches!(left_end, PairingPhase::Failed { .. }));
        assert_eq!(*right.asked_added.lock().unwrap(), 1);
        // Neither recorded the other.
        assert_eq!(left.added.lock().unwrap().len(), 0);
        assert_eq!(right.added.lock().unwrap().len(), 0);
    }

    #[test]
    fn a_removed_device_cant_add_itself_back() {
        let mut other = same_vault();
        other.removed = true;
        let ((left_end, left), (right_end, right)) = talk(giver(true), other, Purpose::AddDevice);
        assert_eq!(right_end, failed(PairingFailure::NotOwn));
        assert!(matches!(left_end, PairingPhase::Failed { .. }));
        // It wasn't even asked.
        assert_eq!(*right.asked_added.lock().unwrap(), 0);
        assert_eq!(left.added.lock().unwrap().len(), 0);
        assert_eq!(right.added.lock().unwrap().len(), 0);
    }

    #[test]
    fn another_vault_is_never_merged() {
        let mut other = Script::new("iMac", Some(true));
        other.vault = Vault::Open("another secret");
        let ((left_end, left), (right_end, _)) = talk(giver(true), other, Purpose::AddDevice);
        assert_eq!(left_end, failed(PairingFailure::OtherVault));
        assert_eq!(right_end, failed(PairingFailure::OtherVault));
        assert_eq!(codes(&left).len(), 0);
    }

    #[test]
    fn a_vault_without_the_key_of_own_devices_is_another_one() {
        // Such as the same file in a synced folder that hasn't synced the
        // key yet: nothing is merged, and adding again later works.
        let mut other = Script::new("iMac", Some(true));
        other.vault = Vault::Open("");
        let ((left_end, left), (right_end, right)) = talk(giver(true), other, Purpose::AddDevice);
        assert_eq!(left_end, failed(PairingFailure::OtherVault));
        assert_eq!(right_end, failed(PairingFailure::OtherVault));
        assert_eq!(codes(&left).len() + codes(&right).len(), 0);
    }

    #[test]
    fn a_locked_vault_or_an_older_version_says_so() {
        let mut locked = Script::new("iMac", Some(true));
        locked.vault = Vault::Locked;
        let ((left_end, _), (right_end, _)) = talk(giver(true), locked, Purpose::AddDevice);
        assert_eq!(left_end, failed(PairingFailure::VaultLocked));
        assert_eq!(right_end, failed(PairingFailure::VaultLocked));

        let older = Script::new("iMac", Some(true));
        let ((left_end, _), _) = talk(giver(true), older, Purpose::AddDevice);
        assert_eq!(left_end, failed(PairingFailure::Version));
    }

    #[test]
    fn without_the_users_confirmation_nothing_is_added_or_given() {
        let ((left_end, left), (right_end, right)) =
            talk(giver(false), newcomer(), Purpose::AddDevice);
        assert_eq!(left_end, failed(PairingFailure::Cancelled));
        assert_eq!(right_end, failed(PairingFailure::PeerDeclined));
        assert_eq!(left.added.lock().unwrap().len(), 0);
        assert_eq!(*right.taken.lock().unwrap(), None);
    }

    #[test]
    fn a_yes_to_the_code_is_not_the_confirmation() {
        // "Codes match" twice, and the yes repeats: still no confirmation.
        let mut left = Script::answering("MacBook", &[Some(true), Some(true), Some(true)]);
        left.vault = Vault::Open("the secret");
        left.authorizes = false;
        let ((left_end, left), (_, right)) = talk(left, newcomer(), Purpose::AddDevice);
        assert_eq!(left_end, failed(PairingFailure::Cancelled));
        assert_eq!(*left.asked_to_authorize.lock().unwrap(), 1);
        assert_eq!(left.added.lock().unwrap().len(), 0);
        assert_eq!(*right.taken.lock().unwrap(), None);

        // A new computer, which gets the vault, confirms nothing; the one
        // that adds, once.
        let ((_, left), (_, right)) = talk(giver(true), newcomer(), Purpose::AddDevice);
        assert_eq!(*left.asked_to_authorize.lock().unwrap(), 1);
        assert_eq!(*right.asked_to_authorize.lock().unwrap(), 0);
        assert_eq!(*right.asked_added.lock().unwrap(), 0);
    }

    #[test]
    fn a_moved_vault_opens_with_its_own_master_password_and_then_syncs() {
        use crate::vault::{EntryInput, VaultPaths};

        let dir = tempfile::tempdir().unwrap();
        let folder = |name: &str| {
            let folder = dir.path().join(name);
            std::fs::create_dir_all(&folder).unwrap();
            folder
        };
        let (a, b) = (folder("a"), folder("b"));
        let paths = |folder: &std::path::Path| VaultPaths::new(folder.join("vault.kdbx"));
        let (mut vault, _) =
            crate::vault::Vault::create(&paths(&a), &SecretString::from("master of a")).unwrap();
        vault.make_own_key(&a.join("backups")).unwrap();
        let mail = vault
            .add_entry(&EntryInput {
                title: "Mail".into(),
                password: Some(SecretString::from("p1")),
                ..EntryInput::default()
            })
            .unwrap();
        vault.save(&a.join("backups")).unwrap();
        let giver = Script::with_vault("MacBook", "", vault, a.join("backups"));

        let ((left_end, left), (right_end, right)) = talk(giver, newcomer(), Purpose::AddDevice);
        assert_eq!(left_end, PairingPhase::Added { vault: true });
        assert_eq!(right_end, PairingPhase::SetMaster);
        // What came is the vault, whole (the conversation checked it, so
        // the side kept it), opened by the secret that came with it, and
        // kept under the new computer's own master password.
        let (file, secret) = right.taken.lock().unwrap().clone().unwrap();
        let secret = SecretString::from(secret);
        let master = SecretString::from("master of b");
        let joined = crate::vault::Vault::join(&paths(&b), &file, &secret, &master).unwrap();
        assert_eq!(joined.entry(&mail).unwrap().summary.title, "Mail");
        drop(joined);

        // The two are copies of one vault now: their entries sync.
        let joined = crate::vault::Vault::unlock(&paths(&b), &master).unwrap();
        let right = Script::with_vault("ThinkPad", "", joined, b.join("backups"));
        let blog = right
            .real_vault()
            .add_entry(&EntryInput {
                title: "Blog".into(),
                ..EntryInput::default()
            })
            .unwrap();
        let ((left_end, left), (right_end, _)) = talk(left, right, Purpose::Sync);
        let added = |end: &PairingPhase| match end {
            PairingPhase::Synced { summary } => summary.vault.logins.added,
            other => panic!("not synced: {other:?}"),
        };
        assert_eq!((added(&left_end), added(&right_end)), (1, 0));
        assert_eq!(
            left.real_vault().entry(&blog).unwrap().summary.title,
            "Blog"
        );
    }

    #[test]
    fn a_computer_waiting_for_a_vault_only_takes_one() {
        let ((left_end, _), (right_end, _)) = talk(
            Script::new("stranger", Some(true)),
            newcomer(),
            Purpose::Pair,
        );
        assert!(matches!(left_end, PairingPhase::Failed { .. }));
        assert_eq!(right_end, failed(PairingFailure::VaultLocked));
    }
}
