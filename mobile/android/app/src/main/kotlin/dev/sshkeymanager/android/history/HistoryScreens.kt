package dev.sshkeymanager.android.history

import dev.sshkeymanager.android.ui.AppSnackbarHost
import android.text.format.DateUtils
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.focusable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.Counts
import dev.sshkeymanager.android.core.HistoryCounts
import dev.sshkeymanager.android.core.HistoryKey
import dev.sshkeymanager.android.core.HistoryOp
import dev.sshkeymanager.android.core.HistorySettled
import dev.sshkeymanager.android.core.SyncHistoryItem
import dev.sshkeymanager.android.core.SyncHistoryRecord
import dev.sshkeymanager.android.core.UndoHostConflict
import dev.sshkeymanager.android.core.UndoOp
import dev.sshkeymanager.android.core.UndoPreview
import dev.sshkeymanager.android.core.UndoResult
import dev.sshkeymanager.android.core.UndoVaultConflict
import dev.sshkeymanager.android.core.UndoVaultItem
import dev.sshkeymanager.android.core.UndoVaultOff
import dev.sshkeymanager.android.core.VaultItemKind
import dev.sshkeymanager.android.devices.SideHeading
import dev.sshkeymanager.android.devices.Took
import dev.sshkeymanager.android.devices.TookLines
import dev.sshkeymanager.android.devices.none
import dev.sshkeymanager.android.ui.components.ChoiceRow
import dev.sshkeymanager.android.ui.components.EmptyState
import dev.sshkeymanager.android.ui.components.ErrorText
import dev.sshkeymanager.android.ui.components.Heading
import dev.sshkeymanager.android.ui.components.Note
import dev.sshkeymanager.android.ui.components.NoteTone
import dev.sshkeymanager.android.ui.components.ScreenColumn
import dev.sshkeymanager.android.ui.components.SecondaryButton
import dev.sshkeymanager.android.ui.components.SectionHeading
import dev.sshkeymanager.android.ui.components.StatusLabel
import dev.sshkeymanager.android.ui.components.VaultTopBar
import dev.sshkeymanager.android.ui.toCount
import java.time.Instant
import java.util.Locale

/** The syncs with the user's devices in the last 30 days, newest first (docs/sync-history.md). */
@Composable
fun SyncHistoryScreen(viewModel: SyncHistoryViewModel, onBack: () -> Unit, onOpen: (String) -> Unit) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    // Again each time the list shows: an Undo opened from it changed a record.
    LaunchedEffect(Unit) { viewModel.load() }
    Scaffold(
        snackbarHost = { AppSnackbarHost() },
        containerColor = MaterialTheme.colorScheme.background,
        topBar = { VaultTopBar(stringResource(R.string.history_title), onBack = onBack) },
    ) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 12) {
            Text(
                stringResource(R.string.history_description),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            when {
                state.loading -> Loading(stringResource(R.string.history_loading))
                state.error != null -> ErrorText(stringResource(state.error!!))
                state.items.isEmpty() ->
                    EmptyState(stringResource(R.string.history_empty), stringResource(R.string.history_empty_text))
                else -> state.items.forEach { item -> HistoryRow(item, onOpen = { onOpen(item.id) }) }
            }
        }
    }
}

/** One sync in the list: with whom, when, who started it, and what it changed here. */
@Composable
private fun HistoryRow(item: SyncHistoryItem, onOpen: () -> Unit) {
    val content: @Composable ColumnScope.() -> Unit = {
        Row(modifier = Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                    itemVerticalAlignment = Alignment.CenterVertically,
                ) {
                    // A record that can't be read doesn't say with whom.
                    if (item.peerName.isNotEmpty()) Text(item.peerName, style = MaterialTheme.typography.titleMedium)
                    when {
                        item.unreadable -> StatusLabel(stringResource(R.string.history_unreadable), critical = true)
                        item.undone != null -> StatusLabel(stringResource(R.string.history_undone))
                        item.undoneInPart != null -> StatusLabel(stringResource(R.string.history_undone_in_part))
                    }
                }
                Text(
                    whenLine(item),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (item.unreadable) {
                    Text(stringResource(R.string.history_unreadable_text), style = MaterialTheme.typography.bodySmall)
                } else {
                    changeLines(item.counts).forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
                }
            }
            // It opens: said by the chevron, as the button role says it to a screen reader.
            if (!item.unreadable) {
                Icon(
                    Icons.AutoMirrored.Filled.KeyboardArrowRight,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(start = 8.dp),
                )
            }
        }
    }
    val colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    val border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    val modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
    // A record that can't be read can't be opened either: no button.
    if (item.unreadable) {
        // Read as one: what it is and why it can't be opened.
        Card(modifier = modifier.semantics(mergeDescendants = true) {}, shape = MaterialTheme.shapes.large, colors = colors, border = border, content = content)
    } else {
        Card(onClick = onOpen, modifier = modifier, shape = MaterialTheme.shapes.large, colors = colors, border = border, content = content)
    }
}

/** One sync opened: what it changed here, item by item, and Undo. */
@Composable
fun SyncRecordScreen(viewModel: SyncRecordViewModel, onBack: () -> Unit, onUndo: () -> Unit) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    // Again each time it shows: back from an Undo, it says so.
    LaunchedEffect(Unit) { viewModel.load() }
    val record = state.record
    Scaffold(
        snackbarHost = { AppSnackbarHost() },
        containerColor = MaterialTheme.colorScheme.background,
        topBar = { VaultTopBar(record?.item?.peerName ?: stringResource(R.string.history_title), onBack = onBack) },
    ) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 16) {
            when {
                record != null -> RecordBody(record, onUndo)
                state.loading -> Loading(stringResource(R.string.history_loading))
                state.error != null -> ErrorText(stringResource(state.error!!))
            }
        }
    }
}

@Composable
private fun ColumnScope.RecordBody(record: SyncHistoryRecord, onUndo: () -> Unit) {
    val item = record.item
    val peer = item.peerName
    Text(whenLine(item), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    item.undoneInPart?.let { at ->
        Note(NoteTone.Info, stringResource(R.string.history_undone_in_part_text, relative(at)))
    }
    item.counts?.let { counts -> BothSides(peer, counts) }
    // Undo under the summary, before the item-by-item detail: no scrolling to find it.
    if (item.undoable) {
        Button(onClick = onUndo, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
            Text(stringResource(R.string.history_undo))
        }
    } else {
        // Why there's no Undo.
        val undone = item.undone
        Text(
            if (undone != null) {
                stringResource(R.string.history_undone_at, relative(undone))
            } else {
                stringResource(R.string.history_nothing_to_undo)
            },
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
    if (record.hosts.isNotEmpty()) {
        Section(stringResource(R.string.servers_title)) {
            Lines(record.hosts.map { host -> Line(host.id, touchText(host.op, host.fields)) })
        }
    }
    if (record.keys.isNotEmpty()) {
        Section(stringResource(R.string.history_keys)) {
            Lines(record.keys.map { key -> Line(keyTitle(key), "${key.keyType} ${shortFingerprint(key.fingerprint)}", mono = true) })
        }
    }
    VaultKinds.forEach { kind ->
        val items = record.items.filter { it.kind == kind }
        if (items.isNotEmpty()) {
            Section(stringResource(kindTitle(kind))) {
                Lines(items.map { change -> Line(title(change.label), touchText(change.op, change.fields)) })
            }
        }
    }
    if (record.conflicts.isNotEmpty()) {
        Section(stringResource(R.string.review_conflicts)) {
            Lines(
                record.conflicts.map { conflict ->
                    Line(if (conflict.kind == null) conflict.id else title(conflict.label), settledText(conflict.settled, peer))
                },
            )
        }
    }
}

/** What the sync changed on this phone, and on the other device as it said. */
@Composable
private fun BothSides(peer: String, counts: HistoryCounts) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            SideHeading(stringResource(R.string.devices_this))
            val here = here(counts)
            if (here.nothing && counts.devicesAdded.isEmpty()) {
                Text(stringResource(R.string.sync_nothing_to_change), style = MaterialTheme.typography.bodyMedium)
            }
            TookLines(here)
            if (counts.devicesAdded.isNotEmpty()) {
                Text(
                    stringResource(R.string.sync_devices_added, counts.devicesAdded.joinToString(", ")),
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
            GroupHeading(peer)
            val there = counts.there?.let { Took(it.hosts, it.keysAdded, it.logins, it.environments, it.shared, it.folders) }
            when {
                there == null -> Text(stringResource(R.string.sync_there_unknown), style = MaterialTheme.typography.bodyMedium)
                there.nothing -> Text(stringResource(R.string.sync_nothing_to_change), style = MaterialTheme.typography.bodyMedium)
                else -> TookLines(there)
            }
        }
    }
}

/**
 * Undo of one sync: what goes back, a choice for each item changed since,
 * what can't be undone and why; then what the Undo did.
 */
@Composable
fun UndoScreen(viewModel: UndoViewModel, onBack: () -> Unit, onDone: () -> Unit) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val shown = state
    // No way back while the Undo writes, the system's back included: it
    // finishes either way, and its result shows here.
    val undoing = shown is UndoViewModel.State.Preview && shown.undoing
    BackHandler(enabled = undoing) {}
    val back = if (undoing) null else onBack
    Scaffold(
        snackbarHost = { AppSnackbarHost() },
        containerColor = MaterialTheme.colorScheme.background,
        topBar = { VaultTopBar(stringResource(R.string.history_title), onBack = back) },
    ) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 16) {
            when (shown) {
                UndoViewModel.State.Loading -> Loading(stringResource(R.string.undo_opening))
                is UndoViewModel.State.Failed -> {
                    ErrorText(stringResource(shown.error))
                    if (shown.retry) SecondaryButton(stringResource(R.string.undo_look_again), onClick = viewModel::load)
                }
                is UndoViewModel.State.Preview -> PreviewBody(shown, viewModel, onDone)
                is UndoViewModel.State.Done -> DoneBody(shown.result, shown.peer, onDone)
            }
        }
    }
}

/** Anything to write or choose: else Undo has nothing to do. */
private val UndoPreview.hasWork: Boolean
    get() = hosts.size + keys.size + vault.size + hostConflicts.size + vaultConflicts.size > 0

@Composable
private fun ColumnScope.PreviewBody(shown: UndoViewModel.State.Preview, viewModel: UndoViewModel, onDone: () -> Unit) {
    val preview = shown.preview
    Heading(stringResource(R.string.undo_title, preview.peerName), stringResource(R.string.undo_intro))
    preview.vaultOff?.let { off -> Note(NoteTone.Info, stringResource(offText(off))) }
    if (!preview.hasWork) {
        Note(
            NoteTone.Info,
            stringResource(if (preview.settled) R.string.undo_nothing_settled else R.string.undo_nothing),
        )
        Button(onClick = onDone, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
            Text(stringResource(R.string.pair_done))
        }
        return
    }
    GoesBack(preview)
    if (preview.hostConflicts.isNotEmpty() || preview.vaultConflicts.isNotEmpty()) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            SectionHeading(stringResource(R.string.undo_since))
            Text(
                stringResource(R.string.undo_since_hint),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        preview.hostConflicts.forEach { conflict ->
            HostConflictCard(conflict, putBack = conflict.id in shown.hosts, enabled = !shown.undoing) {
                viewModel.chooseHost(conflict.id, it)
            }
        }
        preview.vaultConflicts.forEach { conflict ->
            VaultConflictCard(conflict, putBack = conflict.id in shown.vault, enabled = !shown.undoing) {
                viewModel.chooseItem(conflict.id, it)
            }
        }
    }
    if (preview.unavailable.isNotEmpty()) {
        Section(stringResource(R.string.undo_cant), hint = stringResource(R.string.undo_unavailable)) {
            Lines(preview.unavailable.map { item -> Line(title(item.label), touchText(item.op, item.fields)) })
        }
    }
    shown.error?.let { ErrorText(stringResource(it)) }
    if (shown.stale) {
        SecondaryButton(stringResource(R.string.undo_look_again), onClick = viewModel::load)
    } else if (shown.undoing) {
        Loading(stringResource(R.string.undo_running))
    } else {
        Button(onClick = viewModel::undo, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
            Text(stringResource(R.string.undo_confirm))
        }
    }
}

/** What goes back as it was, by kind. */
@Composable
private fun GoesBack(preview: UndoPreview) {
    if (preview.hosts.isEmpty() && preview.keys.isEmpty() && preview.vault.isEmpty()) return
    val returns = preview.returns.associateBy { it.id }
    Section(stringResource(R.string.undo_goes_back)) {
        if (preview.hosts.isNotEmpty()) {
            GroupHeading(stringResource(R.string.servers_title))
            Lines(preview.hosts.map { host -> Line(host.id, stringResource(hostDoes(host.op))) })
        }
        if (preview.keys.isNotEmpty()) {
            GroupHeading(stringResource(R.string.history_keys))
            Lines(preview.keys.map { key -> Line(keyTitle(key), stringResource(R.string.undo_does_key)) })
        }
        VaultKinds.forEach { kind ->
            val changes = preview.vault.filter { it.kind == kind }
            if (changes.isNotEmpty()) {
                GroupHeading(stringResource(kindTitle(kind)))
                Lines(
                    changes.map { change ->
                        val back = returns[change.id]
                        val parts =
                            listOfNotNull(
                                stringResource(vaultDoes(change)),
                                back?.projects?.takeIf { it.isNotEmpty() }?.let {
                                    stringResource(R.string.undo_back_in, it.joinToString(", "))
                                },
                                back?.lost?.takeIf { it.isNotEmpty() }?.let {
                                    stringResource(R.string.undo_back_in_personal, it.joinToString(", "))
                                },
                            )
                        Line(title(change.label), parts.joinToString(" · "))
                    },
                )
            }
        }
    }
}

/** A host both changed since the sync: its options now and before it, and the choice. */
@Composable
private fun HostConflictCard(conflict: UndoHostConflict, putBack: Boolean, enabled: Boolean, onChoose: (Boolean) -> Unit) {
    ChoiceCard(conflict.id, putBack, enabled, onChoose) {
        OptionLines(stringResource(R.string.undo_now), conflict.now, stringResource(R.string.undo_deleted_since))
        OptionLines(stringResource(R.string.undo_before), conflict.before, stringResource(R.string.undo_not_before))
    }
}

@Composable
private fun OptionLines(label: String, lines: List<String>?, none: String) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (lines == null) {
            Text(none, style = MaterialTheme.typography.bodySmall)
        } else {
            lines.forEach { Text(it, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace) }
        }
    }
}

/** One of the vault's items changed since the sync: how, and the choice. */
@Composable
private fun VaultConflictCard(conflict: UndoVaultConflict, putBack: Boolean, enabled: Boolean, onChoose: (Boolean) -> Unit) {
    ChoiceCard(title(conflict.label), putBack, enabled, onChoose) {
        val lines =
            listOfNotNull(
                if (conflict.deletedNow) stringResource(R.string.undo_deleted_since) else null,
                if (conflict.deletedBefore) stringResource(R.string.undo_not_before) else null,
                conflict.fields.takeIf { it.isNotEmpty() }?.let { stringResource(R.string.review_differs, it.joinToString(", ")) },
            )
        lines.forEach {
            Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/** A card with a title, what differs, and "Keep as it is now" or "Put back as before the sync". */
@Composable
private fun ChoiceCard(
    title: String,
    putBack: Boolean,
    enabled: Boolean,
    onChoose: (Boolean) -> Unit,
    details: @Composable ColumnScope.() -> Unit,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            details()
            Column(Modifier.selectableGroup()) {
                ChoiceRow(stringResource(R.string.undo_keep), selected = !putBack, enabled = enabled) { onChoose(false) }
                ChoiceRow(stringResource(R.string.undo_put_back), selected = putBack, enabled = enabled) { onChoose(true) }
            }
        }
    }
}

/** What the Undo did, then what it left and why. */
@Composable
private fun DoneBody(result: UndoResult, peer: String, onDone: () -> Unit) {
    val lines = undoneLines(result)
    // "Nothing was changed" only when nothing failed or was left either: those say why.
    val left = result.failed.isNotEmpty() || result.skipped.isNotEmpty() || result.vaultLeft || result.hostsLeft || result.keysLeft
    val untitled = stringResource(R.string.history_untitled)
    val names = { list: List<String> -> list.joinToString(", ") { it.ifEmpty { untitled } } }
    // The preview's heading stays: what was undone. Focus goes to it, as the
    // button that was focused is gone.
    val focus = remember { FocusRequester() }
    Text(
        text = stringResource(R.string.undo_title, peer),
        style = MaterialTheme.typography.headlineSmall,
        color = MaterialTheme.colorScheme.onBackground,
        // As Heading's title, and focusable so focus can land on it.
        modifier = Modifier.focusRequester(focus).focusable().semantics { heading() },
    )
    LaunchedEffect(Unit) { runCatching { focus.requestFocus() } }
    Column(
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        if (lines.isNotEmpty()) {
            Note(
                NoteTone.Ok,
                text = lines.joinToString("\n"),
                title = stringResource(if (result.partly) R.string.undo_done_partly else R.string.undo_done),
            )
        } else if (!left) {
            Note(NoteTone.Info, stringResource(R.string.undo_nothing_done))
        }
        if (result.vaultLeft) Note(NoteTone.Critical, stringResource(R.string.undo_vault_left))
        if (result.failed.isNotEmpty()) Note(NoteTone.Critical, stringResource(R.string.undo_failed, names(result.failed)))
        if (result.skipped.isNotEmpty()) Note(NoteTone.Warning, stringResource(R.string.undo_skipped, names(result.skipped)))
        if (result.hostsLeft) Note(NoteTone.Warning, stringResource(R.string.undo_hosts_left))
        if (result.keysLeft) Note(NoteTone.Warning, stringResource(R.string.undo_keys_left))
        result.notBack.forEach { back -> Note(NoteTone.Info, stringResource(R.string.undo_not_back, title(back.item), back.project)) }
        if (result.kept > 0u) Note(NoteTone.Info, stringResource(R.string.undo_kept))
    }
    Button(onClick = onDone, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
        Text(stringResource(R.string.pair_done))
    }
}

/** A titled group of item lines, with a hint under the title. */
@Composable
private fun Section(title: String, hint: String? = null, content: @Composable ColumnScope.() -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            SectionHeading(title)
            if (hint != null) {
                Text(hint, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = MaterialTheme.shapes.large,
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        ) {
            Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp), content = content)
        }
    }
}

/** A kind's heading within a section's card, e.g. "Servers" under "Goes back". */
@Composable
private fun GroupHeading(text: String) {
    Box(Modifier.padding(top = 10.dp, bottom = 2.dp)) { SideHeading(text) }
}

/** An item and what happened, or happens, to it. */
private data class Line(val title: String, val detail: String, val mono: Boolean = false)

/** Items one under another, a line between each two; each read as one. */
@Composable
private fun Lines(lines: List<Line>) {
    lines.forEachIndexed { index, line ->
        if (index > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        ItemLine(line.title, line.detail, line.mono)
    }
}

@Composable
private fun ItemLine(title: String, detail: String, mono: Boolean) {
    Column(
        modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp).semantics(mergeDescendants = true) {},
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(title, style = MaterialTheme.typography.bodyLarge)
        Text(
            detail,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            fontFamily = if (mono) FontFamily.Monospace else null,
        )
    }
}

/** Work under way, said in words (a screen reader hears it). */
@Composable
private fun Loading(text: String) {
    Row(
        modifier = Modifier.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
        Text(text, style = MaterialTheme.typography.bodyMedium)
    }
}

/** The vault's kinds in the order the screens list them. */
private val VaultKinds = listOf(VaultItemKind.LOGIN, VaultItemKind.ENVIRONMENT, VaultItemKind.SHARED, VaultItemKind.FOLDER)

private fun kindTitle(kind: VaultItemKind): Int =
    when (kind) {
        VaultItemKind.LOGIN -> R.string.history_logins
        VaultItemKind.ENVIRONMENT -> R.string.history_environments
        VaultItemKind.SHARED -> R.string.history_shared
        VaultItemKind.FOLDER -> R.string.history_folders
    }

/** What the sync changed on this phone, as the sync's summary says it. */
private fun here(counts: HistoryCounts) =
    Took(counts.hosts, counts.keysAdded, counts.logins, counts.environments, counts.shared, counts.folders)

/** The list row's lines of what changed here; "Nothing changed here" when nothing. */
@Composable
private fun changeLines(counts: HistoryCounts?): List<String> {
    val took = counts?.let(::here)
    val lines =
        buildList {
            if (took != null) {
                countsLine(R.string.sync_logins, took.logins)?.let(::add)
                countsLine(R.string.sync_environments, took.environments)?.let(::add)
                countsLine(R.string.sync_hosts, took.hosts)?.let(::add)
                countsLine(R.string.sync_other_items, took.others)?.let(::add)
                if (took.keysAdded > 0u) {
                    add(pluralStringResource(R.plurals.sync_keys_added, took.keysAdded.toCount(), took.keysAdded.toCount()))
                }
            }
            counts?.devicesAdded?.takeIf { it.isNotEmpty() }?.let {
                add(stringResource(R.string.sync_devices_added, it.joinToString(", ")))
            }
        }
    return lines.ifEmpty { listOf(stringResource(R.string.history_nothing_here)) }
}

/** What an Undo changed, kind by kind; none when nothing. */
@Composable
private fun undoneLines(result: UndoResult): List<String> {
    val took = Took(result.hosts, 0u, result.logins, result.environments, result.shared, result.folders)
    return buildList {
        countsLine(R.string.sync_logins, took.logins)?.let(::add)
        countsLine(R.string.sync_environments, took.environments)?.let(::add)
        countsLine(R.string.sync_hosts, took.hosts)?.let(::add)
        countsLine(R.string.sync_other_items, took.others)?.let(::add)
        if (result.keysRemoved > 0u) {
            add(pluralStringResource(R.plurals.undo_keys_removed, result.keysRemoved.toCount(), result.keysRemoved.toCount()))
        }
    }
}

@Composable
private fun countsLine(label: Int, counts: Counts): String? =
    if (counts.none) null else stringResource(label, counts.added.toCount(), counts.changed.toCount(), counts.removed.toCount())

/** "11 Dec 2026, 14:05 · Started on this phone", or "· Automatic" for a sync nobody started. */
@Composable
private fun whenLine(item: SyncHistoryItem): String {
    val context = LocalContext.current
    val date =
        runCatching {
            DateUtils.formatDateTime(
                context,
                Instant.parse(item.at).toEpochMilli(),
                DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_ABBREV_MONTH,
            )
        }.getOrDefault(item.at)
    val who =
        stringResource(
            when {
                // Nobody started it: an automatic sync, whichever side dialled.
                item.auto -> R.string.history_automatic
                item.initiator -> R.string.history_started_here
                else -> R.string.history_started_there
            },
        )
    return stringResource(R.string.history_when, date, who)
}

/**
 * "3 days ago", "yesterday", in the user's language and in lower case: it
 * goes mid-sentence. Under a minute in seconds, never "0 minutes ago".
 */
private fun relative(rfc3339: String): String =
    runCatching {
        val at = Instant.parse(rfc3339).toEpochMilli()
        val now = System.currentTimeMillis()
        val resolution = if (now - at < DateUtils.MINUTE_IN_MILLIS) DateUtils.SECOND_IN_MILLIS else DateUtils.MINUTE_IN_MILLIS
        DateUtils
            .getRelativeTimeSpanString(at, now, resolution)
            .toString()
            .replaceFirstChar { it.lowercase(Locale.getDefault()) }
    }.getOrDefault(rfc3339)

/** What a sync did to an item: "Changed: Password, URL". */
@Composable
private fun touchText(op: HistoryOp, fields: List<String>): String =
    when (op) {
        HistoryOp.ADDED -> stringResource(R.string.history_op_added)
        HistoryOp.CHANGED ->
            if (fields.isEmpty()) {
                stringResource(R.string.history_op_changed_plain)
            } else {
                stringResource(R.string.history_op_changed, fields.joinToString(", "))
            }
        HistoryOp.BINNED -> stringResource(R.string.history_op_binned)
        HistoryOp.UNBINNED -> stringResource(R.string.history_op_unbinned)
        HistoryOp.REMOVED -> stringResource(R.string.history_op_removed)
    }

@Composable
private fun settledText(settled: HistorySettled, peer: String): String =
    when (settled) {
        HistorySettled.MINE -> stringResource(R.string.history_settled_mine)
        HistorySettled.THEIRS -> stringResource(R.string.history_settled_theirs, peer)
        HistorySettled.LATER -> stringResource(R.string.history_settled_later)
        HistorySettled.WAITS -> stringResource(R.string.history_settled_waits)
    }

/** What an Undo does to a host. */
private fun hostDoes(op: UndoOp): Int =
    when (op) {
        UndoOp.ADD -> R.string.undo_does_add
        UndoOp.UPDATE -> R.string.undo_does_update
        UndoOp.DELETE -> R.string.undo_does_delete
    }

/** What an Undo does to one of the vault's items: entries go to the recycle bin, never deleted. */
internal fun vaultDoes(change: UndoVaultItem): Int =
    when {
        change.op == UndoOp.ADD -> R.string.undo_does_add
        change.op == UndoOp.DELETE ->
            if (change.kind == VaultItemKind.FOLDER) R.string.undo_does_delete else R.string.undo_does_bin
        change.removal -> R.string.undo_does_bin
        change.fromBin -> R.string.undo_does_from_bin
        else -> R.string.undo_does_update
    }

private fun offText(off: UndoVaultOff): Int =
    when (off) {
        UndoVaultOff.UNDONE -> R.string.undo_off_undone
        UndoVaultOff.OTHER_VAULT -> R.string.undo_off_other_vault
        UndoVaultOff.NO_COPY -> R.string.undo_off_no_copy
    }

/** `github.com`, or `[git.example.com]:2222` as known_hosts writes another port. */
private fun keyTitle(key: HistoryKey): String = if (key.port.toInt() == 22) key.host else "[${key.host}]:${key.port}"

/** `SHA256:AbCdEf12…`: enough to tell keys apart. */
internal fun shortFingerprint(fingerprint: String): String = if (fingerprint.length > 19) fingerprint.take(19) + "…" else fingerprint

/** An item's name, or "Untitled". */
@Composable
private fun title(label: String): String = label.ifEmpty { stringResource(R.string.history_untitled) }
