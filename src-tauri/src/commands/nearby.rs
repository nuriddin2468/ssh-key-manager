//! The Nearby page: this device on the local network, the others found
//! there, pairing with them, the contacts pairing made, and the user's own
//! devices and syncing with them (see [`crate::nearby`]).

use std::sync::Arc;

use sshkm_core::p2p::conversation::SyncDecisions;
use sshkm_core::p2p::conversation::losses::{LossAnswer, LossQuestion};
use sshkm_core::vault::Contact;
use sshkm_core::vault::envs::files::CloudService;
use sshkm_core::{ErrorCode, ExposeSecret, SecretString};
use tauri::{AppHandle, State};

use super::{Shared, blocking};
use crate::error::{AppError, AppResult};
use crate::nearby::history::{HistoryItem, RecordView, UndoChoices, UndoDone, UndoPreview};
use crate::nearby::items::{ReceivedGroup, SendRequest};
use crate::nearby::ports::{self, FirewallHint};
use crate::nearby::recovery::RecoveryNews;
use crate::nearby::start_over::{StartOverPreview, StartedOver};
use crate::nearby::{
    GetApp, InviteCode, LostKeys, MyDevice, MyLostDevice, Nearby, NearbyStatus, RemovedDevice,
    SharedNearby, VaultFolder,
};

async fn on_nearby<T, F>(nearby: &SharedNearby, work: F) -> AppResult<T>
where
    T: Send + 'static,
    F: FnOnce(&Arc<Nearby>) -> AppResult<T> + Send + 'static,
{
    let nearby = Arc::clone(nearby);
    tauri::async_runtime::spawn_blocking(move || work(&nearby))
        .await
        .map_err(|e| AppError::new(ErrorCode::Io, format!("background task failed: {e}")))?
}

#[tauri::command]
pub async fn nearby_status(nearby: State<'_, SharedNearby>) -> AppResult<NearbyStatus> {
    Ok(nearby.status())
}

/// Renames this device, as others see it.
#[tauri::command]
pub async fn nearby_set_name(
    nearby: State<'_, SharedNearby>,
    name: String,
) -> AppResult<NearbyStatus> {
    on_nearby(&nearby, move |nearby| nearby.set_name(&name)).await
}

/// Makes this device visible on the local network for ten minutes, or hides
/// it. Needs the vault unlocked: a pairing saves a contact there.
#[tauri::command]
pub async fn nearby_set_visible(
    nearby: State<'_, SharedNearby>,
    visible: bool,
) -> AppResult<NearbyStatus> {
    on_nearby(&nearby, move |nearby| nearby.set_visible(visible)).await
}

/// Starts or stops looking for other devices.
#[tauri::command]
pub async fn nearby_set_looking(
    nearby: State<'_, SharedNearby>,
    looking: bool,
) -> AppResult<NearbyStatus> {
    on_nearby(&nearby, move |nearby| nearby.set_looking(looking)).await
}

/// Starts pairing with a device found nearby (its id) or at an address
/// (`host:port`). Returns the pairing's id; the rest comes as events.
#[tauri::command]
pub async fn nearby_pair(nearby: State<'_, SharedNearby>, target: String) -> AppResult<u32> {
    on_nearby(&nearby, move |nearby| nearby.pair(&target)).await
}

/// Sends what `item` names to a device found nearby (its id) or at an
/// address, pairing first if the two don't know each other. Returns the
/// pairing's id; the rest comes as events.
#[tauri::command]
pub async fn nearby_send(
    nearby: State<'_, SharedNearby>,
    target: String,
    item: SendRequest,
) -> AppResult<u32> {
    on_nearby(&nearby, move |nearby| nearby.send(&target, &item)).await
}

/// Whether the codes on both screens match, or whether to accept an item.
#[tauri::command]
pub async fn nearby_answer(
    nearby: State<'_, SharedNearby>,
    id: u32,
    matched: bool,
) -> AppResult<()> {
    nearby.answer(id, matched)
}

/// Makes this computer, which has no vault, visible for ten minutes to be
/// given one by another of the user's computers; or hides it.
#[tauri::command]
pub async fn nearby_join(nearby: State<'_, SharedNearby>, on: bool) -> AppResult<NearbyStatus> {
    on_nearby(&nearby, move |nearby| nearby.join(on)).await
}

/// Shows a new QR code for a phone to scan to become one of the user's
/// devices, or (`on` false) stops showing it. Only builds that offer it.
#[tauri::command]
pub async fn nearby_invite(
    nearby: State<'_, SharedNearby>,
    on: bool,
) -> AppResult<Option<InviteCode>> {
    on_nearby(&nearby, move |nearby| nearby.invite(on)).await
}

/// "No app on the phone yet?": the QR code of the page the phone downloads
/// the app from, and the certificate that signs it. Nothing from the network.
#[tauri::command]
pub fn nearby_get_app() -> AppResult<GetApp> {
    crate::nearby::get_app()
}

/// This computer's firewall, if it may keep the user's devices out, with the
/// command that lets them in. Only reads its settings.
#[tauri::command]
pub async fn nearby_firewall(nearby: State<'_, SharedNearby>) -> AppResult<Option<FirewallHint>> {
    on_nearby(&nearby, |_| Ok(ports::firewall())).await
}

/// On a computer without a vault: shows a new QR code for a phone to scan
/// to give this computer the vault, or (`on` false) stops showing it. Only
/// builds that offer it.
#[tauri::command]
pub async fn nearby_join_invite(
    nearby: State<'_, SharedNearby>,
    on: bool,
) -> AppResult<Option<InviteCode>> {
    on_nearby(&nearby, move |nearby| nearby.join_invite(on)).await
}

/// Makes a device found nearby (its id) or at an address one of the user's
/// devices, giving it the vault if it has none. Returns the conversation's
/// id; the rest comes as events.
#[tauri::command]
pub async fn nearby_add_device(nearby: State<'_, SharedNearby>, target: String) -> AppResult<u32> {
    on_nearby(&nearby, move |nearby| nearby.add_device(&target)).await
}

/// The user's yes to adding a device: with the master password, or with
/// Touch ID / Windows Hello when there is none.
#[tauri::command]
pub async fn nearby_authorize(
    nearby: State<'_, SharedNearby>,
    id: u32,
    master: Option<SecretString>,
) -> AppResult<()> {
    on_nearby(&nearby, move |nearby| nearby.authorize(id, master.as_ref())).await
}

/// Sets up the vault another computer gave, with this computer's own
/// master password, and unlocks it.
#[tauri::command]
pub async fn nearby_finish_join(
    nearby: State<'_, SharedNearby>,
    id: u32,
    master: SecretString,
) -> AppResult<()> {
    on_nearby(&nearby, move |nearby| nearby.finish_join(id, &master)).await
}

/// The user's devices, this computer among them.
#[tauri::command]
pub async fn nearby_devices(nearby: State<'_, SharedNearby>) -> AppResult<Vec<MyDevice>> {
    on_nearby(&nearby, |nearby| nearby.my_devices()).await
}

/// Removes one of the user's devices.
#[tauri::command]
pub async fn nearby_remove_device(
    nearby: State<'_, SharedNearby>,
    key: String,
    delete_chat: Option<bool>,
) -> AppResult<()> {
    on_nearby(&nearby, move |nearby| {
        nearby.remove_device(&key)?;
        nearby.chat_forget(&key, delete_chat.unwrap_or(false));
        Ok(())
    })
    .await
}

/// Remembers that this computer offered to put the key of `fingerprint`
/// of the phone `device` on its servers.
#[tauri::command]
pub async fn nearby_key_offered(
    nearby: State<'_, SharedNearby>,
    device: String,
    fingerprint: String,
) -> AppResult<()> {
    on_nearby(&nearby, move |nearby| {
        nearby.key_offered(&device, &fingerprint)
    })
    .await
}

/// Marks one of the user's devices lost, or one removed before, and `also`
/// the devices the user doesn't know: they are no longer the user's, and the
/// others learn of it, and of its SSH keys to take off servers. `shared`: it
/// has the vault's folder too. With the master password, or with Touch ID /
/// Windows Hello when there is none.
#[tauri::command]
pub async fn nearby_mark_lost(
    nearby: State<'_, SharedNearby>,
    key: String,
    also: Vec<String>,
    shared: bool,
    master: Option<SecretString>,
) -> AppResult<MyLostDevice> {
    on_nearby(&nearby, move |nearby| {
        nearby.mark_lost(&key, &also, shared, master.as_ref())
    })
    .await
}

/// The devices removed from the user's that can still be marked lost.
#[tauri::command]
pub async fn nearby_removed_devices(
    nearby: State<'_, SharedNearby>,
) -> AppResult<Vec<RemovedDevice>> {
    on_nearby(&nearby, |nearby| nearby.removed_devices()).await
}

/// The SSH keys of `device`, lost or about to be, and which of them the
/// user's other computers still need.
#[tauri::command]
pub async fn nearby_lost_keys(
    nearby: State<'_, SharedNearby>,
    device: String,
) -> AppResult<LostKeys> {
    on_nearby(&nearby, move |nearby| nearby.lost_keys(&device)).await
}

/// One more SSH key of `device`, which the user found on a server or
/// elsewhere: a plain public key line.
#[tauri::command]
pub async fn nearby_lost_key_found(
    nearby: State<'_, SharedNearby>,
    device: String,
    public_key: String,
    name: Option<String>,
) -> AppResult<LostKeys> {
    on_nearby(&nearby, move |nearby| {
        nearby.lost_key_found(&device, &public_key, name.as_deref())
    })
    .await
}

/// The user's other computers that said they have the SSH key of
/// `fingerprint`, by name.
#[tauri::command]
pub async fn nearby_key_also_on(
    nearby: State<'_, SharedNearby>,
    fingerprint: String,
) -> AppResult<Vec<String>> {
    on_nearby(&nearby, move |nearby| nearby.key_also_on(&fingerprint)).await
}

/// Where the vault's file is, as far as who else may have it goes.
#[tauri::command]
pub async fn nearby_vault_folder(nearby: State<'_, SharedNearby>) -> AppResult<VaultFolder> {
    on_nearby(&nearby, |nearby| nearby.vault_folder()).await
}

/// The user knows these devices of theirs, which syncs brought.
#[tauri::command]
pub async fn nearby_devices_mine(
    nearby: State<'_, SharedNearby>,
    devices: Vec<String>,
) -> AppResult<()> {
    on_nearby(&nearby, move |nearby| nearby.are_mine(&devices)).await
}

/// What the user's other devices say of a lost one, to ask this user.
#[tauri::command]
pub async fn nearby_loss_questions(
    nearby: State<'_, SharedNearby>,
) -> AppResult<Vec<LossQuestion>> {
    on_nearby(&nearby, |nearby| nearby.loss_questions()).await
}

/// The user's answer to the question about `device`, as `by` asks it. One
/// that marks a device lost is confirmed as [`nearby_mark_lost`] is.
#[tauri::command]
pub async fn nearby_answer_loss(
    nearby: State<'_, SharedNearby>,
    device: String,
    by: String,
    answer: LossAnswer,
    shared: bool,
    master: Option<SecretString>,
) -> AppResult<()> {
    on_nearby(&nearby, move |nearby| {
        nearby.answer_loss(&device, &by, answer, shared, master.as_ref())
    })
    .await
}

/// What there is to say of a recovery key made on another of the user's
/// devices.
#[tauri::command]
pub async fn nearby_recovery_news(nearby: State<'_, SharedNearby>) -> AppResult<RecoveryNews> {
    on_nearby(&nearby, |nearby| nearby.recovery_news()).await
}

/// The user has read that the vault went over to another recovery key.
#[tauri::command]
pub async fn nearby_recovery_read(nearby: State<'_, SharedNearby>) -> AppResult<()> {
    on_nearby(&nearby, |nearby| nearby.recovery_read()).await
}

/// Puts the vault under the recovery key that waits, after the `master`
/// password.
#[tauri::command]
pub async fn nearby_use_recovery_key(
    nearby: State<'_, SharedNearby>,
    master: SecretString,
) -> AppResult<()> {
    on_nearby(&nearby, move |nearby| nearby.use_recovery_key(&master)).await
}

/// The devices marked lost whose SSH keys this computer hasn't dealt with.
#[tauri::command]
pub async fn nearby_lost_devices(nearby: State<'_, SharedNearby>) -> AppResult<Vec<MyLostDevice>> {
    on_nearby(&nearby, |nearby| nearby.lost_devices()).await
}

/// Remembers that this computer dealt with the device `key` lost at `lost`.
#[tauri::command]
pub async fn nearby_lost_handled(
    nearby: State<'_, SharedNearby>,
    key: String,
    lost: String,
) -> AppResult<()> {
    on_nearby(&nearby, move |nearby| nearby.lost_handled(&key, &lost)).await
}

/// What starting over on this computer would take away for good, and
/// whether its vault stays (one in a folder the user chose).
#[tauri::command]
pub async fn nearby_start_over_preview(
    nearby: State<'_, SharedNearby>,
) -> AppResult<StartOverPreview> {
    on_nearby(&nearby, |nearby| nearby.start_over_preview()).await
}

/// Starts over on this computer, once the user confirms in a system dialog:
/// the vault goes with its backups, sync history and chats, and the app
/// restarts.
#[tauri::command]
pub async fn nearby_start_over(nearby: State<'_, SharedNearby>) -> AppResult<()> {
    on_nearby(&nearby, Nearby::start_over).await
}

/// What starting over did here, while this computer has no vault yet and
/// the user hasn't put it away.
#[tauri::command]
pub async fn nearby_started_over(
    nearby: State<'_, SharedNearby>,
) -> AppResult<Option<StartedOver>> {
    on_nearby(&nearby, |nearby| Ok(nearby.started_over())).await
}

/// The user has read what starting over did.
#[tauri::command]
pub async fn nearby_started_over_read(nearby: State<'_, SharedNearby>) -> AppResult<()> {
    on_nearby(&nearby, |nearby| {
        nearby.started_over_read();
        Ok(())
    })
    .await
}

/// Whether this computer is announced to the user's devices while the
/// vault is unlocked.
#[tauri::command]
pub async fn nearby_set_reachable(
    nearby: State<'_, SharedNearby>,
    reachable: bool,
) -> AppResult<NearbyStatus> {
    on_nearby(&nearby, move |nearby| nearby.set_reachable(reachable)).await
}

/// Whether this computer syncs automatically with the user's devices on
/// this network that do too, while the vault is unlocked.
#[tauri::command]
pub async fn nearby_set_auto(nearby: State<'_, SharedNearby>, on: bool) -> AppResult<NearbyStatus> {
    on_nearby(&nearby, move |nearby| nearby.set_auto(on)).await
}

/// Syncs with one of the user's devices (its key), or with every one
/// reachable when there is none, after an automatic sync going on ends.
/// The results come as events.
#[tauri::command]
pub async fn nearby_sync(nearby: State<'_, SharedNearby>, key: Option<String>) -> AppResult<()> {
    on_nearby(&nearby, move |nearby| nearby.sync(key.as_deref())).await
}

/// The user's decisions on what a sync brings.
#[tauri::command]
pub async fn nearby_decide(
    nearby: State<'_, SharedNearby>,
    id: u32,
    decisions: SyncDecisions,
) -> AppResult<()> {
    nearby.decide(id, decisions)
}

/// One text field of a conflict in the sync `id` under review, as this
/// computer (`theirs` false) or the other one has it, for the user to see.
/// A 2FA secret is never shown.
#[tauri::command]
pub async fn nearby_sync_value(
    nearby: State<'_, SharedNearby>,
    id: u32,
    item: String,
    field: String,
    theirs: bool,
) -> AppResult<String> {
    on_nearby(&nearby, move |nearby| {
        Ok(nearby
            .sync_value(id, &item, &field, theirs)?
            .expose_secret()
            .to_owned())
    })
    .await
}

/// The cloud service whose folder holds the vault, if one does: the user's
/// devices then don't sync its entries, the service does.
#[tauri::command]
pub async fn nearby_vault_cloud(
    nearby: State<'_, SharedNearby>,
) -> AppResult<Option<CloudService>> {
    on_nearby(&nearby, |nearby| nearby.vault_cloud()).await
}

/// The sync history on this computer, newest first.
#[tauri::command]
pub async fn nearby_history(nearby: State<'_, SharedNearby>) -> AppResult<Vec<HistoryItem>> {
    on_nearby(&nearby, |nearby| nearby.history()).await
}

/// One sync of the history, item by item.
#[tauri::command]
pub async fn nearby_history_record(
    nearby: State<'_, SharedNearby>,
    id: String,
) -> AppResult<RecordView> {
    on_nearby(&nearby, move |nearby| nearby.history_record(&id)).await
}

/// What undoing the sync `id` would do now, for the user to look at
/// before [`nearby_undo`].
#[tauri::command]
pub async fn nearby_undo_preview(
    nearby: State<'_, SharedNearby>,
    id: String,
) -> AppResult<UndoPreview> {
    on_nearby(&nearby, move |nearby| nearby.undo_preview(&id)).await
}

/// Forgets the Undo previewed: the user closed it.
#[tauri::command]
pub async fn nearby_undo_close(nearby: State<'_, SharedNearby>) -> AppResult<()> {
    nearby.undo_close();
    Ok(())
}

/// Undoes the sync `id` as previewed, with the conflicts in `choices` put
/// back as before it.
#[tauri::command]
pub async fn nearby_undo(
    nearby: State<'_, SharedNearby>,
    id: String,
    choices: UndoChoices,
) -> AppResult<UndoDone> {
    on_nearby(&nearby, move |nearby| nearby.undo(&id, &choices)).await
}

/// Cancels a pairing, or forgets one that is over.
#[tauri::command]
pub async fn nearby_close(nearby: State<'_, SharedNearby>, id: u32) -> AppResult<()> {
    nearby.close(id);
    Ok(())
}

/// The hosts file group that came with pairing `id`, for the Hosts file page
/// to show as a change; `None` once another one came.
#[tauri::command]
pub async fn nearby_received_group(
    nearby: State<'_, SharedNearby>,
    id: u32,
) -> AppResult<Option<ReceivedGroup>> {
    Ok(nearby.received_group(id))
}

#[tauri::command]
pub async fn nearby_contacts(app: AppHandle, state: State<'_, Shared>) -> AppResult<Vec<Contact>> {
    blocking(&state, move |state| {
        state.vault.with_quietly(&app, |vault| Ok(vault.contacts()))
    })
    .await
}

/// Forgets a contact. To send it anything again, the two devices pair again.
#[tauri::command]
pub async fn nearby_remove_contact(
    app: AppHandle,
    state: State<'_, Shared>,
    nearby: State<'_, SharedNearby>,
    key: String,
    delete_chat: Option<bool>,
) -> AppResult<()> {
    let nearby = Arc::clone(&nearby);
    blocking(&state, move |state| {
        let removed = state.vault.change(&app, &state.backup_dir, |vault| {
            Ok(vault.remove_contact(&key))
        })?;
        if removed {
            // Its chat link closes now, and the chat goes if the user said so.
            nearby.chat_forget(&key, delete_chat.unwrap_or(false));
            Ok(())
        } else {
            Err(AppError::not_found("that device is not a contact"))
        }
    })
    .await
}
