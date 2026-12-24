package dev.sshkeymanager.android.devices

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.GitSite
import dev.sshkeymanager.android.core.LostDevice
import dev.sshkeymanager.android.core.LostKey
import dev.sshkeymanager.android.terminal.Fingerprint
import dev.sshkeymanager.android.ui.AppSnackbarHost
import dev.sshkeymanager.android.ui.components.CheckRow
import dev.sshkeymanager.android.ui.components.ConfirmFields
import dev.sshkeymanager.android.ui.components.Heading
import dev.sshkeymanager.android.ui.components.ScreenColumn
import dev.sshkeymanager.android.ui.components.SecondaryButton
import dev.sshkeymanager.android.ui.components.SectionHeading
import dev.sshkeymanager.android.ui.components.UserConfirm
import dev.sshkeymanager.android.ui.components.VaultTopBar

/** How the user marks a device lost; `notMine` are the devices brought by syncs that they say aren't theirs. */
internal class MarkAnswers(
    val onKey: (notMine: Set<String>, slotId: String, key: ByteArray) -> Unit,
    val onPassword: (notMine: Set<String>, password: String) -> Unit,
    val onCancel: () -> Unit,
)

/**
 * Before a device is marked lost: what that does, and whose the devices are
 * that syncs brought here, since someone with the lost one could have added
 * one of their own. It takes the fingerprint or the master password.
 */
@Composable
internal fun MarkLostScreen(mark: MarkState, confirm: UserConfirm, answers: MarkAnswers) {
    val device = mark.ahead.device
    val brought = mark.ahead.brought
    var unticked by rememberSaveable(device.key) { mutableStateOf(emptyList<String>()) }
    // Not one that went meanwhile.
    val notMine = brought.filter { it.key in unticked }
    val keys = notMine.map { it.key }.toSet()
    DevicePage(onBack = answers.onCancel) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            // Where it came from and its first name: another may go by this one now.
            Heading(stringResource(R.string.lost_title, device.name), origin(device))
            Line(stringResource(R.string.lost_text))
        }
        if (brought.isNotEmpty()) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeading(stringResource(R.string.lost_brought))
                Muted(stringResource(R.string.lost_brought_hint))
                brought.forEach { other ->
                    CheckRow(
                        label = other.name,
                        checked = other.key !in keys,
                        enabled = !mark.sending,
                        detail = origin(other),
                    ) { mine -> unticked = if (mine) unticked - other.key else unticked + other.key }
                }
            }
        }
        ConfirmFields(
            confirm = confirm,
            title =
                if (notMine.isEmpty()) {
                    stringResource(R.string.loss_prompt_title, promptName(device))
                } else {
                    val names = (listOf(device) + notMine).map { promptName(it) }
                    stringResource(R.string.lost_prompt_many, names.joinToString(", "))
                },
            error = mark.error?.let { stringResource(it) },
            onKey = { slotId, key -> answers.onKey(keys, slotId, key) },
            onPassword = { answers.onPassword(keys, it) },
            enabled = !mark.sending,
        )
    }
}

/**
 * What is left to do about a device marked lost. The phone takes no key off
 * a server: it names them, for a computer to do it.
 */
@Composable
internal fun LostScreen(lost: LostState, onDone: () -> Unit, onLater: () -> Unit) {
    val device = lost.device
    DevicePage(onBack = onLater) {
        Heading(
            stringResource(R.string.lost_done_title, device.name),
            device.unheard.takeIf { it.isNotEmpty() }?.let { stringResource(R.string.lost_unheard, it.joinToString(", ")) },
        )
        LostKeys(device)
        // It had, or may have had, a key that lets it in there.
        if (device.keys.isNotEmpty() || device.more || !device.told) GitKeys(lost.gitSites)
        Section(stringResource(R.string.lost_next_title, device.name)) {
            Line(stringResource(R.string.lost_passwords))
            if (!device.phone) Line(stringResource(R.string.lost_accounts))
            if (!device.recoveryRenewed) Line(stringResource(R.string.lost_recovery))
        }
        Button(onClick = onDone, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
            Text(stringResource(R.string.pair_done))
        }
        SecondaryButton(stringResource(R.string.update_later), onClick = onLater)
    }
}

/** The lost device's SSH keys, to take off servers on a computer. */
@Composable
private fun LostKeys(device: LostDevice) {
    if (device.told && !device.more && device.keys.isEmpty()) {
        Line(stringResource(R.string.lost_keys_none, device.name))
        return
    }
    Section(stringResource(R.string.lost_keys)) {
        device.keys.forEach { key -> KeyLines(key) }
        if (!device.told) {
            Line(stringResource(R.string.lost_keys_unknown, device.name))
        } else if (device.more) {
            Muted(stringResource(R.string.lost_keys_more))
        }
    }
}

@Composable
private fun KeyLines(key: LostKey) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        val kind = stringResource(R.string.fingerprint_label, key.kind)
        Fingerprint(key.name?.let { "$it · $kind" } ?: kind, key.fingerprint)
        if (key.maybe.isNotEmpty()) {
            Muted(stringResource(R.string.lost_key_maybe, key.maybe.joinToString(", ")))
        } else if (key.agent) {
            Muted(stringResource(R.string.lost_key_agent))
        }
    }
}

/** The git services the user has, where only the website takes a key off. */
@Composable
private fun GitKeys(sites: List<GitSite>) {
    if (sites.isEmpty()) {
        Line(stringResource(R.string.lost_git_none))
        return
    }
    val browser = LocalUriHandler.current
    Section(stringResource(R.string.lost_git)) {
        sites.forEach { site ->
            val page = site.keysPage
            if (page == null) {
                Line(site.name)
            } else {
                // Nothing to open it with: the name still says where to go.
                SecondaryButton(stringResource(R.string.lost_git_open, site.name), onClick = { runCatching { browser.openUri(page) } })
            }
        }
    }
}

/** A page over My devices, back to it with `onBack`. */
@Composable
internal fun DevicePage(onBack: () -> Unit, content: @Composable () -> Unit) {
    BackHandler(onBack = onBack)
    Scaffold(
        snackbarHost = { AppSnackbarHost() },
        containerColor = MaterialTheme.colorScheme.background,
        topBar = { VaultTopBar(stringResource(R.string.devices_title), onBack = onBack) },
    ) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 24) { content() }
    }
}

@Composable
internal fun Section(title: String, content: @Composable () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        SectionHeading(title)
        content()
    }
}

@Composable
internal fun Line(text: String) = Text(text, style = MaterialTheme.typography.bodyMedium)

@Composable
internal fun Muted(text: String) =
    Text(text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
