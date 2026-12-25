package dev.sshkeymanager.android.devices

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Phone
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.AutoNote
import dev.sshkeymanager.android.core.Counts
import dev.sshkeymanager.android.core.DeviceWaits
import dev.sshkeymanager.android.core.Failure
import dev.sshkeymanager.android.core.KeyNote
import dev.sshkeymanager.android.core.MyDevice
import dev.sshkeymanager.android.core.SyncChoices
import dev.sshkeymanager.android.core.SyncReport
import dev.sshkeymanager.android.core.SyncReview
import dev.sshkeymanager.android.core.VaultItemConflict
import dev.sshkeymanager.android.core.VaultNotSynced
import dev.sshkeymanager.android.ui.components.ActionCard
import dev.sshkeymanager.android.ui.components.CardAction
import dev.sshkeymanager.android.ui.components.CheckRow
import dev.sshkeymanager.android.ui.components.ChoiceRow
import dev.sshkeymanager.android.ui.components.Menu
import dev.sshkeymanager.android.ui.components.MenuItem
import dev.sshkeymanager.android.ui.components.OverflowMenu
import dev.sshkeymanager.android.ui.components.ScreenColumn
import dev.sshkeymanager.android.ui.components.SecondaryButton
import dev.sshkeymanager.android.ui.components.InboxIcon
import dev.sshkeymanager.android.ui.components.PauseCircleIcon
import dev.sshkeymanager.android.ui.components.SectionHeading
import dev.sshkeymanager.android.ui.components.SwitchRow
import dev.sshkeymanager.android.ui.components.UserConfirm
import dev.sshkeymanager.android.ui.components.VaultTopBar
import dev.sshkeymanager.android.ui.AppSnackbarHost
import dev.sshkeymanager.android.ui.NoticeEffect
import dev.sshkeymanager.android.ui.plusSaturating
import dev.sshkeymanager.android.ui.rememberAppSnackbar
import dev.sshkeymanager.android.ui.theme.AppTheme
import dev.sshkeymanager.android.ui.toCount
import kotlinx.coroutines.launch

/**
 * The user's devices, and syncing with them. While this screen is on, the
 * phone looks for them and they can reach it.
 */
@Composable
fun DevicesScreen(
    viewModel: DevicesViewModel,
    /** How the user confirms that a device is lost. */
    confirm: UserConfirm,
    onBack: () -> Unit,
    onAddAgain: () -> Unit,
    onGiveVault: () -> Unit,
    onHistory: () -> Unit = {},
    onUndo: (String) -> Unit = {},
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    LocalNetworkPermission(asked = state.needsPermission, onAnswer = viewModel::permissionAnswered)
    val snackbar = rememberAppSnackbar()
    NoticeEffect(viewModel.notice, snackbar)
    var renaming by remember { mutableStateOf(false) }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    DisposableEffect(lifecycle) {
        val observer =
            LifecycleEventObserver { _, event ->
                when (event) {
                    Lifecycle.Event.ON_START -> viewModel.show()
                    Lifecycle.Event.ON_STOP -> viewModel.hide()
                    else -> {}
                }
            }
        lifecycle.addObserver(observer)
        onDispose {
            lifecycle.removeObserver(observer)
            viewModel.leave()
        }
    }
    val sync = state.sync
    if (sync is SyncState.Review) {
        ReviewScreen(sync.peer, sync.review, viewModel, onDecide = viewModel::decide)
        return
    }
    // Over any screen here: the sync waits for the answer.
    RiskyQuestions(sync, viewModel)
    state.loss?.let { loss ->
        LossScreen(
            loss,
            confirm,
            LossAnswers(
                onKeepBoth = viewModel::keepBoth,
                onKey = viewModel::markLostWithKey,
                onPassword = viewModel::markLostWithPassword,
                onLater = viewModel::closeLoss,
            ),
        )
        return
    }
    state.mark?.let { mark ->
        MarkLostScreen(
            mark,
            confirm,
            MarkAnswers(onKey = viewModel::markWithKey, onPassword = viewModel::markWithPassword, onCancel = viewModel::closeMark),
        )
        return
    }
    state.lost?.let { lost ->
        LostScreen(lost, onDone = { viewModel.lostDone(lost.device) }, onLater = viewModel::closeLost)
        return
    }
    state.startOver?.let { start ->
        StartOverScreen(
            start,
            confirm,
            StartOverAnswers(
                onKey = viewModel::startOverWithKey,
                onPassword = viewModel::startOverWithPassword,
                onCancel = viewModel::closeStartOver,
            ),
        )
        return
    }
    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        containerColor = MaterialTheme.colorScheme.background,
        topBar = { VaultTopBar(stringResource(R.string.devices_title), onBack = onBack) },
    ) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 16) {
            state.keyProblem?.let { problem ->
                Text(
                    stringResource(R.string.devices_key_problem, problem),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                )
            }
            if (!state.added) {
                // A computer adds it again.
                AttentionCard(
                    title = stringResource(R.string.devices_not_added_title),
                    body = stringResource(R.string.devices_not_added_body),
                    action = stringResource(R.string.devices_add_again),
                    onAction = onAddAgain,
                )
            }
            state.questions.forEach { question ->
                AttentionCard(
                    title = stringResource(R.string.loss_notice, question.by.name, question.device.name),
                    body = stringResource(R.string.loss_notice_body),
                    action = stringResource(R.string.loss_answer),
                    onAction = { viewModel.openLoss(question) },
                )
            }
            state.left.forEach { device ->
                ActionCard(
                    title = stringResource(R.string.lost_done_title, device.name),
                    body = stringResource(R.string.lost_left),
                    margins = PaddingValues(0.dp),
                ) {
                    CardAction(stringResource(R.string.lost_skip)) { viewModel.lostDone(device) }
                    CardAction(stringResource(R.string.lost_continue)) { viewModel.openLeft(device) }
                }
            }
            Text(
                text =
                    stringResource(
                        when {
                            state.denied -> R.string.devices_denied
                            !state.onLocalNetwork -> R.string.devices_no_wifi
                            state.reachable -> R.string.devices_reachable
                            else -> R.string.devices_hint
                        },
                    ),
                style = MaterialTheme.typography.bodyMedium,
                color =
                    if (state.denied || !state.onLocalNetwork) {
                        MaterialTheme.colorScheme.error
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
            )
            if (state.denied) {
                val context = LocalContext.current
                SecondaryButton(stringResource(R.string.scan_settings), onClick = {
                    context.startActivity(
                        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", context.packageName, null)),
                    )
                })
            }
            if (state.added) {
                // Denied, the hint above says why for the switch too, with
                // the button to the settings: no second message here.
                SwitchRow(
                    title = stringResource(R.string.devices_auto),
                    checked = state.auto,
                    onChange = viewModel::setAuto,
                    body = stringResource(R.string.devices_auto_hint),
                )
            }
            state.waitingFor?.let { computer ->
                if (!sync.busy) WaitingForComputer(computer, onStop = viewModel::stopWaiting)
            }
            SyncStatus(sync, onCancel = viewModel::cancel, onDismiss = viewModel::dismiss, onUndo = onUndo)
            val others = state.devices.filter { !it.`this` }
            if (others.isEmpty()) {
                Text(stringResource(R.string.devices_empty), style = MaterialTheme.typography.bodyMedium)
            }
            state.devices.forEach { device ->
                DeviceRow(
                    device = device,
                    here = state.found.containsKey(device.key),
                    busy = sync.busy,
                    onSync = { viewModel.sync(device.key) },
                    onRename = { renaming = true },
                    onMine = { viewModel.isMine(device.key) },
                    onLost = { viewModel.openMark(device.key) },
                )
            }
            if (others.isNotEmpty() && state.found.isEmpty() && !state.denied && state.onLocalNetwork) {
                Text(
                    stringResource(R.string.devices_none_here),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            // Records stay 30 days, also once this phone is no longer added.
            SecondaryButton(stringResource(R.string.history_open), onClick = onHistory, enabled = !sync.busy)
            if (state.added) {
                OutlinedButton(
                    onClick = onGiveVault,
                    enabled = !sync.busy,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                ) { Text(stringResource(R.string.devices_give)) }
                TextButton(onClick = onAddAgain, enabled = !sync.busy, modifier = Modifier.heightIn(min = 48.dp)) {
                    Text(stringResource(R.string.devices_add_again))
                }
            }
            if (state.removed.isNotEmpty()) {
                val lost =
                    state.removed.map { device ->
                        MenuItem(stringResource(R.string.devices_removed_item, device.name)) { viewModel.openMark(device.key) }
                    }
                Menu(lost) { open ->
                    TextButton(onClick = open, enabled = !sync.busy, modifier = Modifier.heightIn(min = 48.dp)) {
                        Text(stringResource(R.string.devices_removed))
                    }
                }
            }
            TextButton(onClick = viewModel::openStartOver, enabled = !sync.busy, modifier = Modifier.heightIn(min = 48.dp)) {
                Text(stringResource(R.string.start_over), color = if (sync.busy) Color.Unspecified else MaterialTheme.colorScheme.error)
            }
        }
    }
    if (renaming) {
        val current = state.devices.firstOrNull { it.`this` }?.name.orEmpty()
        RenameDialog(current, onDone = { name ->
            renaming = false
            if (name != null) viewModel.rename(name)
        })
    }
}

/** What a sync would bring that can run commands here: asked before it does. */
@Composable
private fun RiskyQuestions(sync: SyncState, viewModel: DevicesViewModel) {
    when (sync) {
        is SyncState.AskHosts ->
            Ask(
                title = stringResource(R.string.sync_risky_hosts_title, sync.peer),
                body = stringResource(R.string.sync_risky_hosts_body),
                lines = sync.hosts.flatMap { host -> host.lines.map { "${host.host}: $it" } },
                onAnswer = viewModel::allowHosts,
            )
        is SyncState.AskVariables ->
            Ask(
                title = stringResource(R.string.sync_risky_variables_title, sync.peer),
                body = stringResource(R.string.sync_risky_variables_body),
                lines = sync.environments.flatMap { env -> env.variables.map { "${env.environment}: ${it.name}=${it.value}" } },
                onAnswer = viewModel::allowVariables,
            )
        else -> {}
    }
}

/**
 * Asks Android 17 for the local network while the view model waits for it
 * (`asked`); the answer goes back through `onAnswer`. Earlier versions
 * grant it with the app.
 */
@Composable
private fun LocalNetworkPermission(asked: Boolean, onAnswer: (Boolean) -> Unit) {
    val request = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission(), onAnswer)
    LaunchedEffect(asked) {
        if (asked) request.launch(ACCESS_LOCAL_NETWORK)
    }
}

/** The new computer this phone gave its vault to syncs with it next: the phone stays reachable meanwhile. */
@Composable
private fun WaitingForComputer(computer: String, onStop: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite },
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(stringResource(R.string.devices_waiting, computer), style = MaterialTheme.typography.titleSmall)
                Text(
                    stringResource(R.string.devices_waiting_body),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            TextButton(onClick = onStop, modifier = Modifier.heightIn(min = 48.dp)) {
                Text(stringResource(R.string.devices_waiting_stop))
            }
        }
    }
}

/** What stops this phone's syncs until the user does something about it, with the button to do it. */
@Composable
private fun AttentionCard(title: String, body: String, action: String, onAction: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                title,
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.semantics { heading() },
            )
            Text(body, style = MaterialTheme.typography.bodyMedium)
            Button(onClick = onAction, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text(action)
            }
        }
    }
}

/** Renaming this phone; `onDone` gets the new name, or null. */
@Composable
private fun RenameDialog(current: String, onDone: (String?) -> Unit) {
    var name by remember { mutableStateOf(current) }
    AlertDialog(
        onDismissRequest = { onDone(null) },
        title = { Text(stringResource(R.string.devices_rename_title)) },
        text = {
            OutlinedTextField(
                value = name,
                onValueChange = { name = it.take(MAX_NAME) },
                label = { Text(stringResource(R.string.devices_rename_label)) },
                singleLine = true,
            )
        },
        confirmButton = {
            TextButton(onClick = { onDone(name.trim()) }, enabled = name.isNotBlank()) {
                Text(stringResource(R.string.devices_rename_save))
            }
        },
        dismissButton = { TextButton(onClick = { onDone(null) }) { Text(stringResource(R.string.action_cancel)) } },
    )
}

private const val ACCESS_LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK"
private const val MAX_NAME = 64

@Composable
internal fun DeviceRow(
    device: MyDevice,
    here: Boolean,
    busy: Boolean,
    onSync: () -> Unit,
    onRename: () -> Unit,
    onMine: () -> Unit = {},
    onLost: () -> Unit = {},
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        TextThenAction(
            // The ⋮ brings room of its own at the end, the actions under a row theirs.
            modifier =
                Modifier.padding(
                    start = 16.dp,
                    end = if (device.`this` || device.throughLost) 16.dp else 4.dp,
                    top = 16.dp,
                    bottom = if (device.throughLost) 0.dp else 16.dp,
                ),
            text = {
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    if (device.phone) {
                        Icon(Icons.Filled.Phone, contentDescription = stringResource(R.string.devices_phone))
                    }
                    // One stop for a screen reader: the name, where it is and its notes.
                    Column(
                        modifier = Modifier.semantics(mergeDescendants = true) {},
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        Text(device.name, style = MaterialTheme.typography.titleMedium)
                        Text(
                            text =
                                when {
                                    device.`this` -> stringResource(R.string.devices_this)
                                    here -> stringResource(R.string.devices_here)
                                    else -> stringResource(R.string.devices_away)
                                },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        DeviceNotes(device, here)
                    }
                }
            },
            action = {
                if (device.`this`) {
                    TextButton(onClick = onRename, modifier = Modifier.heightIn(min = 48.dp)) {
                        Text(stringResource(R.string.devices_rename))
                    }
                } else {
                    // What waits is reviewed by the same sync by hand, which shows it.
                    // Named with the device: five buttons don't all say "Sync".
                    val waits = device.waits.total() > 0
                    val described = stringResource(if (waits) R.string.devices_review_with else R.string.devices_sync_with, device.name)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        OutlinedButton(
                            onClick = onSync,
                            enabled = here && !busy,
                            modifier =
                                Modifier
                                    .heightIn(min = 48.dp)
                                    .semantics { contentDescription = described },
                        ) {
                            Text(stringResource(if (waits) R.string.devices_review else R.string.devices_sync))
                        }
                        // One that came through a lost device has it under the row.
                        if (!device.throughLost) {
                            val lost = if (device.phone) R.string.devices_lost_phone else R.string.devices_lost_computer
                            OverflowMenu(
                                stringResource(R.string.devices_more, device.name),
                                listOf(MenuItem(stringResource(lost), onLost)),
                                enabled = !busy,
                            )
                        }
                    }
                }
            },
        )
        if (device.throughLost) {
            FlowRow(modifier = Modifier.align(Alignment.End).padding(horizontal = 4.dp).padding(bottom = 4.dp), horizontalArrangement = Arrangement.End) {
                RowAction(stringResource(R.string.devices_lost), stringResource(R.string.devices_removed_item, device.name), onLost, enabled = !busy)
                RowAction(stringResource(R.string.devices_mine), stringResource(R.string.devices_mine_named, device.name), onMine)
            }
        }
    }
}

/** An action under a row; `described` names its device too, for a screen reader. */
@Composable
private fun RowAction(label: String, described: String, onClick: () -> Unit, enabled: Boolean = true) {
    TextButton(
        onClick = onClick,
        enabled = enabled,
        modifier = Modifier.heightIn(min = 48.dp).semantics { contentDescription = described },
    ) { Text(label) }
}

/**
 * A row's text with its button at the end, or under it once the text
 * would be squeezed: past its longest word, so no word breaks in two, or
 * into a narrow column of many lines (large text sizes, narrow screens,
 * longer languages).
 */
@Composable
private fun TextThenAction(text: @Composable () -> Unit, action: @Composable () -> Unit, modifier: Modifier = Modifier) {
    Layout(contents = listOf(text, action), modifier = modifier) { (texts, actions), constraints ->
        val gap = 12.dp.roundToPx()
        val width = constraints.maxWidth
        val button = actions.first().measure(Constraints(maxWidth = width))
        val textMeasurable = texts.first()
        val beside = width - button.width - gap
        val wraps = textMeasurable.maxIntrinsicWidth(Constraints.Infinity) > beside
        val least = (if (wraps) MIN_WRAPPED else MIN_TEXT).roundToPx()
        val fits = beside >= maxOf(textMeasurable.minIntrinsicWidth(Constraints.Infinity), least)
        if (fits) {
            val placed = textMeasurable.measure(Constraints(maxWidth = beside))
            val height = maxOf(placed.height, button.height)
            layout(width, height) {
                placed.place(0, (height - placed.height) / 2)
                button.place(width - button.width, (height - button.height) / 2)
            }
        } else {
            val placed = textMeasurable.measure(Constraints(maxWidth = width))
            layout(width, placed.height + gap + button.height) {
                placed.place(0, 0)
                button.place(0, placed.height + gap)
            }
        }
    }
}

/** Least room a row's text gets beside its button, and one that goes onto more lines there. */
private val MIN_TEXT = 120.dp
private val MIN_WRAPPED = 160.dp

/** How many changes from a device wait for this user. */
private fun DeviceWaits?.total(): Long = this?.let { it.changes.toLong() + it.conflicts.toLong() } ?: 0

/**
 * What a device's row says under its name: that it came through a device
 * that is lost now, that it isn't on the key the user's devices share since
 * one was lost, or on their new recovery key, what waits for the user, then what automatic syncs with it say (the core says it only while the switch
 * is on, and a failure only while the device is here). Words, never colour
 * alone; the icons repeat them.
 */
@Composable
private fun DeviceNotes(device: MyDevice, here: Boolean) {
    if (device.throughLost) RowNote(Icons.Filled.Warning, stringResource(R.string.devices_through_lost), warning = true)
    when (device.keyNote) {
        KeyNote.BEHIND ->
            RowNote(Icons.Filled.Info, stringResource(if (here) R.string.devices_key_behind_here else R.string.devices_key_behind))
        KeyNote.OLD -> RowNote(Icons.Filled.Info, stringResource(R.string.devices_key_old))
        KeyNote.RECOVERY -> RowNote(Icons.Filled.Info, stringResource(R.string.devices_key_recovery))
        null -> {}
    }
    val waits = device.waits.total()
    if (waits > 0) {
        val count = waits.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        RowNote(InboxIcon, pluralStringResource(R.plurals.devices_waits, count, count), warning = true)
    }
    when (val note = device.auto) {
        is AutoNote.Failing ->
            RowNote(
                Icons.Filled.Warning,
                stringResource(R.string.devices_auto_failed, stringResource(autoReason(note.reason))),
                warning = true,
            )
        AutoNote.Off -> RowNote(PauseCircleIcon, stringResource(R.string.devices_auto_off_there))
        AutoNote.Old -> RowNote(PauseCircleIcon, stringResource(R.string.devices_auto_old))
        AutoNote.Learn -> RowNote(Icons.Filled.Info, stringResource(R.string.devices_auto_learn))
        null -> {}
    }
}

/** Why automatic syncs with a device keep failing, short, as the desktop says it. */
private fun autoReason(reason: Failure): Int =
    when (reason) {
        Failure.NOT_REACHED -> R.string.devices_auto_reason_unreachable
        Failure.TIMED_OUT -> R.string.devices_auto_reason_timed_out
        Failure.PEER_LEFT, Failure.BROKEN -> R.string.devices_auto_reason_broken
        Failure.VERSION, Failure.UNSUPPORTED, Failure.OLD_RECOVERY_KEY -> R.string.devices_auto_reason_version
        Failure.VAULT_LOCKED -> R.string.devices_auto_reason_locked
        else -> R.string.devices_auto_reason_other
    }

@Composable
private fun RowNote(icon: ImageVector, text: String, warning: Boolean = false) {
    val color = if (warning) AppTheme.notes.warning.icon else MaterialTheme.colorScheme.onSurfaceVariant
    val style = MaterialTheme.typography.bodySmall
    // As tall as a line of the note, whatever the text size.
    val size = with(LocalDensity.current) { style.lineHeight.toDp() }
    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.Top) {
        Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(size))
        Text(text, style = style, color = color)
    }
}

/** How a sync goes, or went: shown on My devices. */
@Composable
internal fun SyncStatus(sync: SyncState, onCancel: () -> Unit, onDismiss: () -> Unit, onUndo: ((String) -> Unit)? = null) {
    when (sync) {
        is SyncState.Running ->
            Row(
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
            ) {
                CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                Text(
                    text =
                        if (sync.peer != null) {
                            stringResource(R.string.sync_running, sync.peer)
                        } else {
                            stringResource(R.string.sync_running_unnamed)
                        },
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.weight(1f),
                )
                TextButton(onClick = onCancel) { Text(stringResource(R.string.action_cancel)) }
            }
        is SyncState.Done -> Summary(sync.peer, sync.report, onDismiss, onUndo)
        is SyncState.Failed ->
            Card(modifier = Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite }) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.sync_failed), style = MaterialTheme.typography.titleMedium)
                    Text(stringResource(syncFailureText(sync.reason)), style = MaterialTheme.typography.bodyMedium)
                    TextButton(onClick = onDismiss) { Text(stringResource(R.string.pair_done)) }
                }
            }
        else -> {}
    }
}

@Composable
private fun Summary(peer: String?, report: SyncReport, onDismiss: () -> Unit, onUndo: ((String) -> Unit)?) {
    Card(modifier = Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite }) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                if (peer != null) stringResource(R.string.sync_done, peer) else stringResource(R.string.sync_done_unnamed),
                style = MaterialTheme.typography.titleMedium,
            )
            // What changed on each side: here, and there as the other device said.
            SideHeading(stringResource(R.string.devices_this))
            val here = Took.here(report)
            if (here.nothing && report.devicesAdded.isEmpty()) {
                Text(stringResource(R.string.sync_nothing_to_change), style = MaterialTheme.typography.bodyMedium)
            }
            TookLines(here)
            report.devicesAdded.takeIf { it.isNotEmpty() }?.let {
                Text(stringResource(R.string.sync_devices_added, it.joinToString(", ")))
            }
            SideHeading(peer ?: stringResource(R.string.sync_side_other))
            val there = Took.there(report)
            when {
                // Not said (an older version, or its writes failed): not known, never "nothing".
                there == null ->
                    Text(stringResource(R.string.sync_there_unknown), style = MaterialTheme.typography.bodyMedium)
                there.nothing ->
                    Text(stringResource(R.string.sync_nothing_to_change), style = MaterialTheme.typography.bodyMedium)
                else -> TookLines(there)
            }
            if (report.keysDiffer.isNotEmpty()) {
                Text(
                    stringResource(R.string.sync_keys_differ, report.keysDiffer.joinToString(", ")),
                    color = MaterialTheme.colorScheme.error,
                )
            }
            if (report.conflicts > 0u) {
                Text(pluralStringResource(R.plurals.sync_conflicts_wait, report.conflicts.toCount(), report.conflicts.toCount()))
            }
            if (report.deferred > 0u) {
                Text(pluralStringResource(R.plurals.sync_deferred, report.deferred.toCount(), report.deferred.toCount()))
            }
            when (val off = report.vaultNotSynced) {
                is VaultNotSynced.Cloud -> Text(stringResource(R.string.sync_vault_cloud, off.service))
                VaultNotSynced.Version -> Text(stringResource(R.string.sync_vault_version))
                null -> {}
            }
            // Wraps to two lines where both don't fit (Uzbek on a narrow phone).
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(onClick = onDismiss, modifier = Modifier.heightIn(min = 48.dp)) {
                    Text(stringResource(R.string.pair_done))
                }
                // The history kept the sync, and Undo has something to put back.
                val record = report.record
                if (record != null && onUndo != null) {
                    TextButton(onClick = { onUndo(record) }, modifier = Modifier.heightIn(min = 48.dp)) {
                        Text(stringResource(R.string.history_undo))
                    }
                }
            }
        }
    }
}

/** What a sync changed on one side. */
internal class Took(
    val hosts: Counts,
    val keysAdded: UInt,
    val logins: Counts,
    val environments: Counts,
    val shared: Counts,
    val folders: Counts,
) {
    /** The vault's other items (shared environments, folders), in one line. */
    val others =
        Counts(
            shared.added.plusSaturating(folders.added),
            shared.changed.plusSaturating(folders.changed),
            shared.removed.plusSaturating(folders.removed),
        )

    /** Nothing changed: each count is none (a sum could wrap round to none). */
    val nothing: Boolean
        get() = listOf(hosts, logins, environments, shared, folders).all { it.none } && keysAdded == 0u

    companion object {
        /** What changed on this phone. */
        fun here(report: SyncReport) =
            Took(report.hosts, report.keysAdded, report.logins, report.environments, report.shared, report.folders)

        /** What changed on the other device, as it said; `null` when it didn't (an older version, failed writes): not known. */
        fun there(report: SyncReport): Took? =
            report.there?.let { Took(it.hosts, it.keysAdded, it.logins, it.environments, it.shared, it.folders) }
    }
}

@Composable
internal fun SideHeading(name: String) {
    Text(name, style = MaterialTheme.typography.labelLarge, modifier = Modifier.semantics { heading() })
}

@Composable
internal fun TookLines(took: Took) {
    CountsLine(R.string.sync_logins, took.logins)
    CountsLine(R.string.sync_environments, took.environments)
    CountsLine(R.string.sync_hosts, took.hosts)
    CountsLine(R.string.sync_other_items, took.others)
    if (took.keysAdded > 0u) {
        Text(
            pluralStringResource(R.plurals.sync_keys_added, took.keysAdded.toCount(), took.keysAdded.toCount()),
            style = MaterialTheme.typography.bodyMedium,
        )
    }
}

@Composable
private fun CountsLine(label: Int, counts: Counts) {
    if (counts.none) return
    Text(
        stringResource(label, counts.added.toCount(), counts.changed.toCount(), counts.removed.toCount()),
        style = MaterialTheme.typography.bodyMedium,
    )
}

@Composable
private fun Ask(title: String, body: String, lines: List<String>, onAnswer: (Boolean) -> Unit) {
    AlertDialog(
        onDismissRequest = {},
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(body)
                lines.forEach { Text(it, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
            }
        },
        confirmButton = { TextButton(onClick = { onAnswer(true) }) { Text(stringResource(R.string.sync_allow)) } },
        dismissButton = { TextButton(onClick = { onAnswer(false) }) { Text(stringResource(R.string.sync_dont_allow)) } },
    )
}

/**
 * What this user decides on before the sync goes on, sections only when
 * they have something: what both changed, what runs a program or opens
 * access, and deletions past the day's limit. Whatever is left unchosen
 * waits for the next sync.
 */
@Composable
private fun ReviewScreen(
    peer: String,
    review: SyncReview,
    viewModel: DevicesViewModel,
    onDecide: (SyncChoices?) -> Unit,
) {
    val hostChoice = remember { mutableStateMapOf<String, Boolean>() }
    val vaultChoice = remember { mutableStateMapOf<String, Boolean>() }
    val apply = remember { mutableStateMapOf<String, Boolean>() }
    var delete by remember { mutableStateOf(false) }
    Scaffold(
        snackbarHost = { AppSnackbarHost() },
        containerColor = MaterialTheme.colorScheme.background,
        topBar = { VaultTopBar(stringResource(R.string.review_title, peer), onBack = { onDecide(null) }) },
    ) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 16) {
            Text(stringResource(R.string.review_body), style = MaterialTheme.typography.bodyMedium)
            if (review.hostConflicts.isNotEmpty() || review.vaultConflicts.isNotEmpty()) {
                SectionHeading(stringResource(R.string.review_conflicts))
                review.hostConflicts.forEach { conflict ->
                    KeepOrTake(conflict.host, peer, hostChoice[conflict.host]) { hostChoice[conflict.host] = it }
                }
                review.vaultConflicts.forEach { conflict ->
                    VaultConflictCard(conflict, peer, vaultChoice[conflict.id], viewModel) { vaultChoice[conflict.id] = it }
                }
                Text(stringResource(R.string.review_history), style = MaterialTheme.typography.bodySmall)
            }
            if (review.riskyHosts.isNotEmpty() || review.riskyVault.isNotEmpty()) {
                SectionHeading(stringResource(R.string.review_risky))
                review.riskyHosts.forEach { host ->
                    CheckRow(
                        label = host.host,
                        checked = apply[host.host] == true,
                        detail = host.lines.joinToString("\n"),
                        code = true,
                    ) { apply[host.host] = it }
                }
                review.riskyVault.forEach { item ->
                    CheckRow(
                        label = item.label,
                        checked = apply[item.id] == true,
                        detail = stringResource(R.string.review_loads_code, item.risky.joinToString(", ")),
                        code = true,
                    ) { apply[item.id] = it }
                }
            }
            val deletions = review.hostDeletions.size + review.vaultDeletions.size
            if (deletions > 0) {
                SectionHeading(pluralStringResource(R.plurals.review_deletions, deletions, peer, deletions))
                (review.hostDeletions + review.vaultDeletions.map { it.label }).forEach {
                    Text(it, style = MaterialTheme.typography.bodyMedium)
                }
                CheckRow(label = stringResource(R.string.review_delete_too), checked = delete) { delete = it }
            }
            Button(
                onClick = {
                    onDecide(
                        SyncChoices(
                            mine = hostChoice.filterValues { !it }.keys.toList(),
                            theirs = hostChoice.filterValues { it }.keys.toList(),
                            apply = review.riskyHosts.map { it.host }.filter { apply[it] == true },
                            decline = review.riskyHosts.map { it.host }.filter { apply[it] != true },
                            delete = delete,
                            vaultMine = vaultChoice.filterValues { !it }.keys.toList(),
                            vaultTheirs = vaultChoice.filterValues { it }.keys.toList(),
                            vaultApply = review.riskyVault.map { it.id }.filter { apply[it] == true },
                            vaultDecline = review.riskyVault.map { it.id }.filter { apply[it] != true },
                        ),
                    )
                },
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            ) { Text(stringResource(R.string.review_go_on)) }
            SecondaryButton(stringResource(R.string.action_cancel), onClick = { onDecide(null) })
        }
    }
}

/** Keep this phone's or take the peer's: one radio group, read as one. */
@Composable
private fun KeepOrTakeChoices(peer: String, taken: Boolean?, onChoose: (Boolean) -> Unit) {
    Column(Modifier.selectableGroup()) {
        ChoiceRow(stringResource(R.string.review_keep_mine), selected = taken == false) { onChoose(false) }
        ChoiceRow(stringResource(R.string.review_take_theirs, peer), selected = taken == true) { onChoose(true) }
    }
}

/** One item both changed: keep this phone's (`false`) or take the computer's (`true`). */
@Composable
private fun KeepOrTake(label: String, peer: String, taken: Boolean?, onChoose: (Boolean) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(label, style = MaterialTheme.typography.titleSmall)
        KeepOrTakeChoices(peer, taken, onChoose)
    }
}

@Composable
private fun VaultConflictCard(
    conflict: VaultItemConflict,
    peer: String,
    taken: Boolean?,
    viewModel: DevicesViewModel,
    onChoose: (Boolean) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var shown by remember { mutableStateOf<Pair<String, Pair<String?, String?>>?>(null) }
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(conflict.label, style = MaterialTheme.typography.titleSmall)
            Text(
                stringResource(
                    when {
                        conflict.deletedHere -> R.string.review_deleted_here
                        conflict.deletedThere -> R.string.review_deleted_there
                        else -> R.string.review_changed_both
                    },
                    peer,
                ),
                style = MaterialTheme.typography.bodySmall,
            )
            if (conflict.fields.isNotEmpty()) {
                Text(
                    stringResource(R.string.review_differs, conflict.fields.joinToString(", ") { it.label }),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            conflict.fields.filter { it.mayShow }.forEach { field ->
                TextButton(onClick = {
                    scope.launch {
                        val mine = viewModel.value(conflict.id, field.id, theirs = false)
                        val theirs = viewModel.value(conflict.id, field.id, theirs = true)
                        shown = field.label to (mine to theirs)
                    }
                }) { Text(stringResource(R.string.review_show_values, field.label)) }
            }
            KeepOrTakeChoices(peer, taken, onChoose)
        }
    }
    shown?.let { (field, values) ->
        AlertDialog(
            onDismissRequest = { shown = null },
            title = { Text(field) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    // A value that can't be shown says so: an empty one would
                    // look like a value.
                    val unavailable = stringResource(R.string.review_value_unavailable)
                    Text(stringResource(R.string.review_value_here, values.first ?: unavailable), fontFamily = FontFamily.Monospace)
                    Text(stringResource(R.string.review_value_there, peer, values.second ?: unavailable), fontFamily = FontFamily.Monospace)
                }
            },
            confirmButton = { TextButton(onClick = { shown = null }) { Text(stringResource(R.string.pair_done)) } },
        )
    }
}

/** What to tell the user about why a sync didn't go through. */
@androidx.annotation.StringRes
fun syncFailureText(reason: Failure): Int =
    when (reason) {
        Failure.NOT_REACHED -> R.string.sync_failure_not_reached
        Failure.BUSY -> R.string.sync_failure_busy
        Failure.DECLINED, Failure.PEER_DECLINED -> R.string.sync_failure_declined
        Failure.CANCELLED -> R.string.pair_failure_cancelled
        Failure.PEER_LEFT -> R.string.sync_failure_peer_left
        Failure.TIMED_OUT -> R.string.sync_failure_timed_out
        Failure.VAULT_LOCKED -> R.string.sync_failure_vault_locked
        Failure.VERSION, Failure.UNSUPPORTED -> R.string.sync_failure_version
        Failure.CODE_CLOSED,
        Failure.WRONG_COMPUTER,
        Failure.BROKEN,
        Failure.JOIN_CODE,
        Failure.ADD_CODE,
        Failure.RECOVERY_KEY_UNSAVED,
        -> R.string.sync_failure_broken
        Failure.NOT_SAVED -> R.string.sync_failure_not_saved
        Failure.OTHER_VAULT -> R.string.pair_failure_other_vault
        Failure.NOT_OWN -> R.string.sync_failure_not_own
        Failure.LOSS_ASKED -> R.string.sync_failure_loss_asked
        Failure.PEER_LOSS_ASKED -> R.string.sync_failure_peer_loss_asked
        Failure.OLD_RECOVERY_KEY -> R.string.sync_failure_old_recovery_key
    }

/** None added, changed or removed. */
internal val Counts.none: Boolean
    get() = added == 0u && changed == 0u && removed == 0u
