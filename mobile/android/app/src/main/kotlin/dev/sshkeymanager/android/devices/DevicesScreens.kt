package dev.sshkeymanager.android.devices

import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Phone
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.Counts
import dev.sshkeymanager.android.core.MyDevice
import dev.sshkeymanager.android.core.SyncChoices
import dev.sshkeymanager.android.core.SyncReport
import dev.sshkeymanager.android.core.SyncReview
import dev.sshkeymanager.android.core.VaultItemConflict
import dev.sshkeymanager.android.core.VaultNotSynced
import dev.sshkeymanager.android.pairing.failureText
import dev.sshkeymanager.android.ui.components.Heading
import dev.sshkeymanager.android.ui.components.ScreenColumn
import dev.sshkeymanager.android.ui.components.SecondaryButton
import dev.sshkeymanager.android.ui.components.VaultTopBar
import kotlinx.coroutines.launch

/**
 * The user's devices, and syncing with them. While this screen is on, the
 * phone looks for them and they can reach it.
 */
@Composable
fun DevicesScreen(viewModel: DevicesViewModel, onBack: () -> Unit) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    LocalNetworkPermission()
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
            viewModel.hide()
        }
    }
    val sync = state.sync
    if (sync is SyncState.Review) {
        ReviewScreen(sync.peer, sync.review, viewModel, onDecide = viewModel::decide)
        return
    }
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = { VaultTopBar(stringResource(R.string.devices_title), onBack = onBack) },
    ) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 16) {
            Text(
                text =
                    stringResource(
                        when {
                            state.denied -> R.string.devices_denied
                            state.reachable -> R.string.devices_reachable
                            else -> R.string.devices_hint
                        },
                    ),
                style = MaterialTheme.typography.bodyMedium,
                color = if (state.denied) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
            )
            SyncStatus(sync, onCancel = viewModel::cancel, onDismiss = viewModel::dismiss)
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
                )
            }
            if (others.isNotEmpty() && state.found.isEmpty() && !state.denied) {
                Text(
                    stringResource(R.string.devices_none_here),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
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

/** Android 17 asks for the local network; earlier versions grant it with the app. */
@Composable
private fun LocalNetworkPermission() {
    if (Build.VERSION.SDK_INT < ANDROID_17) return
    val context = LocalContext.current
    val request = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    LaunchedEffect(Unit) {
        if (ContextCompat.checkSelfPermission(context, ACCESS_LOCAL_NETWORK) != PackageManager.PERMISSION_GRANTED) {
            request.launch(ACCESS_LOCAL_NETWORK)
        }
    }
}

private const val ANDROID_17 = 37
private const val ACCESS_LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK"

@Composable
private fun DeviceRow(device: MyDevice, here: Boolean, busy: Boolean, onSync: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (device.phone) {
                Icon(Icons.Filled.Phone, contentDescription = stringResource(R.string.devices_phone))
            }
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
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
            }
            if (!device.`this`) {
                OutlinedButton(onClick = onSync, enabled = here && !busy, modifier = Modifier.heightIn(min = 48.dp)) {
                    Text(stringResource(R.string.devices_sync))
                }
            }
        }
    }
}

@Composable
private fun SyncStatus(sync: SyncState, onCancel: () -> Unit, onDismiss: () -> Unit) {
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
        is SyncState.Done -> Summary(sync.peer, sync.report, onDismiss)
        is SyncState.Failed ->
            Card(modifier = Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite }) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.sync_failed), style = MaterialTheme.typography.titleMedium)
                    Text(stringResource(failureText(sync.reason)), style = MaterialTheme.typography.bodyMedium)
                    TextButton(onClick = onDismiss) { Text(stringResource(R.string.pair_done)) }
                }
            }
        else -> {}
    }
}

@Composable
private fun Summary(peer: String?, report: SyncReport, onDismiss: () -> Unit) {
    Card(modifier = Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite }) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                if (peer != null) stringResource(R.string.sync_done, peer) else stringResource(R.string.sync_done_unnamed),
                style = MaterialTheme.typography.titleMedium,
            )
            CountsLine(R.string.sync_logins, report.logins)
            CountsLine(R.string.sync_environments, report.environments)
            CountsLine(R.string.sync_hosts, report.hosts)
            if (report.keysAdded > 0u) {
                Text(pluralStringResource(R.plurals.sync_keys_added, report.keysAdded.toInt(), report.keysAdded.toInt()))
            }
            report.devicesAdded.takeIf { it.isNotEmpty() }?.let {
                Text(stringResource(R.string.sync_devices_added, it.joinToString(", ")))
            }
            if (report.keysDiffer.isNotEmpty()) {
                Text(
                    stringResource(R.string.sync_keys_differ, report.keysDiffer.joinToString(", ")),
                    color = MaterialTheme.colorScheme.error,
                )
            }
            if (report.conflicts > 0u) {
                Text(pluralStringResource(R.plurals.sync_conflicts_wait, report.conflicts.toInt(), report.conflicts.toInt()))
            }
            if (report.deferred > 0u) {
                Text(pluralStringResource(R.plurals.sync_deferred, report.deferred.toInt(), report.deferred.toInt()))
            }
            when (val off = report.vaultNotSynced) {
                is VaultNotSynced.Cloud -> Text(stringResource(R.string.sync_vault_cloud, off.service))
                VaultNotSynced.Version -> Text(stringResource(R.string.sync_vault_version))
                null -> {}
            }
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.pair_done)) }
        }
    }
}

@Composable
private fun CountsLine(label: Int, counts: Counts) {
    if (counts.added + counts.changed + counts.removed == 0u) return
    Text(
        stringResource(label, counts.added.toInt(), counts.changed.toInt(), counts.removed.toInt()),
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
        containerColor = MaterialTheme.colorScheme.background,
        topBar = { VaultTopBar(stringResource(R.string.review_title, peer), onBack = { onDecide(null) }) },
    ) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 16) {
            Text(stringResource(R.string.review_body), style = MaterialTheme.typography.bodyMedium)
            if (review.hostConflicts.isNotEmpty() || review.vaultConflicts.isNotEmpty()) {
                Section(stringResource(R.string.review_conflicts))
                review.hostConflicts.forEach { conflict ->
                    KeepOrTake(conflict.host, peer, hostChoice[conflict.host]) { hostChoice[conflict.host] = it }
                }
                review.vaultConflicts.forEach { conflict ->
                    VaultConflictCard(conflict, peer, vaultChoice[conflict.id], viewModel) { vaultChoice[conflict.id] = it }
                }
                Text(stringResource(R.string.review_history), style = MaterialTheme.typography.bodySmall)
            }
            if (review.riskyHosts.isNotEmpty() || review.riskyVault.isNotEmpty()) {
                Section(stringResource(R.string.review_risky))
                review.riskyHosts.forEach { host ->
                    Toggle(
                        label = host.host,
                        detail = host.lines.joinToString("\n"),
                        checked = apply[host.host] == true,
                    ) { apply[host.host] = it }
                }
                review.riskyVault.forEach { item ->
                    Toggle(
                        label = item.label,
                        detail = stringResource(R.string.review_loads_code, item.risky.joinToString(", ")),
                        checked = apply[item.id] == true,
                    ) { apply[item.id] = it }
                }
            }
            val deletions = review.hostDeletions.size + review.vaultDeletions.size
            if (deletions > 0) {
                Section(pluralStringResource(R.plurals.review_deletions, deletions, peer, deletions))
                (review.hostDeletions + review.vaultDeletions.map { it.label }).forEach {
                    Text(it, style = MaterialTheme.typography.bodyMedium)
                }
                Toggle(label = stringResource(R.string.review_delete_too), detail = null, checked = delete) { delete = it }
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

@Composable
private fun Section(title: String) {
    Text(title, style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
}

/** One item both changed: keep this phone's (`false`) or take the computer's (`true`). */
@Composable
private fun KeepOrTake(label: String, peer: String, taken: Boolean?, onChoose: (Boolean) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(label, style = MaterialTheme.typography.titleSmall)
        Choice(stringResource(R.string.review_keep_mine), selected = taken == false) { onChoose(false) }
        Choice(stringResource(R.string.review_take_theirs, peer), selected = taken == true) { onChoose(true) }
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
                Text(stringResource(R.string.review_differs, conflict.fields.joinToString(", ")), style = MaterialTheme.typography.bodySmall)
            }
            conflict.fieldsShown.forEach { field ->
                TextButton(onClick = {
                    scope.launch {
                        val mine = viewModel.value(conflict.id, field, theirs = false)
                        val theirs = viewModel.value(conflict.id, field, theirs = true)
                        shown = field to (mine to theirs)
                    }
                }) { Text(stringResource(R.string.review_show_values, field)) }
            }
            Choice(stringResource(R.string.review_keep_mine), selected = taken == false) { onChoose(false) }
            Choice(stringResource(R.string.review_take_theirs, peer), selected = taken == true) { onChoose(true) }
        }
    }
    shown?.let { (field, values) ->
        AlertDialog(
            onDismissRequest = { shown = null },
            title = { Text(field) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.review_value_here, values.first.orEmpty()), fontFamily = FontFamily.Monospace)
                    Text(stringResource(R.string.review_value_there, peer, values.second.orEmpty()), fontFamily = FontFamily.Monospace)
                }
            },
            confirmButton = { TextButton(onClick = { shown = null }) { Text(stringResource(R.string.pair_done)) } },
        )
    }
}

@Composable
private fun Choice(label: String, selected: Boolean, onSelect: () -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).selectable(selected, role = Role.RadioButton, onClick = onSelect),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        RadioButton(selected = selected, onClick = null)
        Text(label, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
private fun Toggle(label: String, detail: String?, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).toggleable(checked, role = Role.Checkbox, onValueChange = onChange),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Checkbox(checked = checked, onCheckedChange = null)
        Column {
            Text(label, style = MaterialTheme.typography.bodyMedium)
            if (detail != null) Text(detail, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
        }
    }
}
