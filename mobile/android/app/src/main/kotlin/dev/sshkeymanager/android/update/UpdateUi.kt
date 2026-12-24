package dev.sshkeymanager.android.update

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.AppUpdate
import dev.sshkeymanager.android.core.ChangeKind
import dev.sshkeymanager.android.ui.components.ActionCard
import dev.sshkeymanager.android.ui.components.CardAction
import dev.sshkeymanager.android.ui.components.Note
import dev.sshkeymanager.android.ui.components.NoteTone
import dev.sshkeymanager.android.ui.components.SecondaryButton
import dev.sshkeymanager.android.ui.components.SwitchRow

/**
 * What updating asks first, and Android's own question once the APK is
 * handed over: the screens that can start an update hold one of these.
 * [openSessions] counts the SSH sessions an update would close.
 */
class UpdateFlow(
    val updater: Updater,
    private val openSessions: () -> Int,
) {
    var asking by mutableStateOf<Ask?>(null)
        private set

    var whatsNew by mutableStateOf<AppUpdate?>(null)

    sealed interface Ask {
        data class Sessions(val update: AppUpdate, val count: Int) : Ask

        /** To install [update], or updates by themselves if there is none. */
        data class Permission(val update: AppUpdate?) : Ask
    }

    /** "Update": asks about open sessions, then about the permission, then updates. */
    fun start(update: AppUpdate, sessionsAsked: Boolean = false) {
        whatsNew = null
        val count = openSessions()
        asking =
            when {
                count > 0 && !sessionsAsked -> Ask.Sessions(update, count)
                !updater.canInstall() -> Ask.Permission(update)
                else -> {
                    updater.update(update)
                    null
                }
            }
    }

    /** "Update automatically": turned on, and the permission it needs asked for. */
    fun turnOnAutoInstall() {
        updater.setAutoInstall(true)
        if (!updater.canInstall()) asking = Ask.Permission(null)
    }

    fun dismiss() {
        asking = null
    }
}

@Composable
fun rememberUpdateFlow(updater: Updater, openSessions: () -> Int): UpdateFlow = remember(updater) { UpdateFlow(updater, openSessions) }

/** The dialogs of [flow], and Android's install question when it comes. */
@Composable
fun UpdateDialogs(flow: UpdateFlow) {
    val context = LocalContext.current
    val state by flow.updater.state.collectAsStateWithLifecycle()
    val updated by flow.updater.updated.collectAsStateWithLifecycle()
    val confirm = (state as? UpdateState.Installing)?.confirm
    LaunchedEffect(confirm) {
        if (confirm != null) {
            flow.updater.confirmShown()
            runCatching { context.startActivity(confirm) }
        }
    }
    flow.whatsNew?.let { update ->
        WhatsNewDialog(
            update,
            onUpdate = if (update == updated) null else ({ flow.start(update) }),
            onClose = { flow.whatsNew = null },
        )
    }
    when (val ask = flow.asking) {
        is UpdateFlow.Ask.Sessions ->
            AlertDialog(
                onDismissRequest = flow::dismiss,
                title = { Text(stringResource(R.string.update_sessions_title)) },
                text = { Text(pluralStringResource(R.plurals.update_sessions_body, ask.count, ask.count)) },
                confirmButton = {
                    TextButton(onClick = { flow.start(ask.update, sessionsAsked = true) }) {
                        Text(stringResource(R.string.update_sessions_confirm))
                    }
                },
                dismissButton = { TextButton(onClick = flow::dismiss) { Text(stringResource(R.string.action_cancel)) } },
            )
        is UpdateFlow.Ask.Permission ->
            AlertDialog(
                onDismissRequest = flow::dismiss,
                title = { Text(stringResource(R.string.update_permission_title)) },
                text = {
                    Text(stringResource(if (ask.update != null) R.string.update_permission_body else R.string.update_permission_body_auto))
                },
                confirmButton = {
                    TextButton(onClick = {
                        flow.dismiss()
                        runCatching { context.startActivity(AndroidUpdateSystem.installSettings(context)) }
                    }) { Text(stringResource(R.string.update_permission_open)) }
                },
                dismissButton = { TextButton(onClick = flow::dismiss) { Text(stringResource(R.string.action_cancel)) } },
            )
        null -> Unit
    }
}

/**
 * The banner on the logins list: while a newer version is offered,
 * downloading or installing, or else once after an update, or else, if this
 * is the place for an offer ([offers]), the one to update automatically.
 */
@Composable
fun UpdateBanner(flow: UpdateFlow, offers: Boolean = true) {
    val state by flow.updater.state.collectAsStateWithLifecycle()
    val choices by flow.updater.choices.collectAsStateWithLifecycle()
    val updated by flow.updater.updated.collectAsStateWithLifecycle()
    when (val current = state) {
        is UpdateState.Available ->
            if (choices.bannerFor(current.update)) {
                ActionCard(
                    title = stringResource(R.string.update_available, current.update.version),
                    body = stringResource(R.string.update_banner_body),
                ) {
                    CardAction(stringResource(R.string.update_later)) { flow.updater.later(current.update) }
                    CardAction(stringResource(R.string.update_whats_new)) { flow.whatsNew = current.update }
                    CardAction(stringResource(R.string.update_update)) { flow.start(current.update) }
                }
            } else {
                QuietCard(flow, updated, offers && choices.offersAutoInstall)
            }
        is UpdateState.Downloading ->
            ActionCard(
                title = stringResource(R.string.update_downloading, current.update.version),
                body = null,
                live = true,
                extra = {
                    LinearProgressIndicator(
                        progress = { current.done },
                        modifier = Modifier.fillMaxWidth().padding(top = 12.dp, bottom = 12.dp, end = 8.dp),
                    )
                },
            )
        is UpdateState.Installing ->
            ActionCard(
                title = stringResource(R.string.update_installing, current.update.version),
                body = stringResource(R.string.update_installing_body),
                live = true,
                extra = { LinearProgressIndicator(Modifier.fillMaxWidth().padding(top = 12.dp, bottom = 12.dp, end = 8.dp)) },
            ) {
                CardAction(stringResource(R.string.update_cancel), flow.updater::cancelInstall)
            }
        is UpdateState.Failed -> {
            val update = current.update
            if (update != null) {
                ActionCard(
                    title = stringResource(failureTitle(current)),
                    body = failureBody(current)?.let { stringResource(it) },
                    live = true,
                ) {
                    CardAction(stringResource(R.string.action_close), flow.updater::dismissFailure)
                    CardAction(stringResource(R.string.action_retry)) { flow.start(update) }
                }
            } else {
                QuietCard(flow, updated, offers && choices.offersAutoInstall)
            }
        }
        else -> QuietCard(flow, updated, offers && choices.offersAutoInstall)
    }
}

/** With no newer version to tell of: what was updated, or the offer to do it automatically. */
@Composable
private fun QuietCard(flow: UpdateFlow, updated: AppUpdate?, offer: Boolean) {
    when {
        updated != null ->
            ActionCard(title = stringResource(R.string.update_updated, updated.version), body = null) {
                CardAction(stringResource(R.string.action_close), flow.updater::dismissUpdated)
                CardAction(stringResource(R.string.update_whats_new)) { flow.whatsNew = updated }
            }
        offer ->
            ActionCard(
                title = stringResource(R.string.update_auto_title),
                body = stringResource(R.string.update_auto_body),
            ) {
                CardAction(stringResource(R.string.offer_not_now)) { flow.updater.setAutoInstall(false) }
                CardAction(stringResource(R.string.offer_turn_on), flow::turnOnAutoInstall)
            }
    }
}

@StringRes
private fun failureTitle(state: UpdateState.Failed): Int =
    when (state.problem) {
        Problem.CHECK -> R.string.update_failed_check
        Problem.DOWNLOAD -> R.string.update_failed_download
        Problem.REFUSED -> R.string.update_refused
        Problem.INSTALL -> R.string.update_failed_install
    }

@StringRes
private fun failureBody(state: UpdateState.Failed): Int? =
    when (state.problem) {
        Problem.CHECK, Problem.DOWNLOAD -> R.string.update_failed_connection
        Problem.INSTALL -> null
        Problem.REFUSED ->
            when (state.refusal) {
                Refusal.CERTIFICATE -> R.string.update_refused_certificate
                Refusal.CHECKSUM -> R.string.update_refused_checksum
                Refusal.VERSION -> R.string.update_refused_version
                Refusal.NOT_AN_APK, Refusal.OTHER_APP, null -> R.string.update_refused_other
            }
    }

/** The notes of each version newer than the installed one, or, without [onUpdate], of those an update brought. */
@Composable
fun WhatsNewDialog(update: AppUpdate, onUpdate: (() -> Unit)?, onClose: () -> Unit) {
    val close = @Composable { TextButton(onClick = onClose) { Text(stringResource(R.string.action_close)) } }
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text(stringResource(R.string.update_whats_new_title, update.version)) },
        text = {
            if (update.releases.isEmpty()) {
                Text(stringResource(R.string.update_no_notes))
            } else {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    update.releases.forEach { release ->
                        if (update.releases.size > 1) {
                            item(key = release.version) {
                                Text(
                                    stringResource(R.string.update_release_heading, release.version, release.date),
                                    style = MaterialTheme.typography.titleSmall,
                                    modifier = Modifier.semantics { heading() },
                                )
                            }
                        }
                        items(release.changes) { change ->
                            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                kindLabel(change.kind)?.let { label ->
                                    Text(
                                        stringResource(label),
                                        style = MaterialTheme.typography.labelMedium,
                                        color =
                                            if (change.kind == ChangeKind.SECURITY || change.kind == ChangeKind.NOTICE) {
                                                MaterialTheme.colorScheme.error
                                            } else {
                                                MaterialTheme.colorScheme.primary
                                            },
                                    )
                                }
                                Text(change.text, style = MaterialTheme.typography.bodyMedium)
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            if (onUpdate != null) TextButton(onClick = onUpdate) { Text(stringResource(R.string.update_update)) } else close()
        },
        dismissButton = if (onUpdate != null) close else null,
    )
}

/** The label above a note; none for a kind added after this version. */
@StringRes
private fun kindLabel(kind: ChangeKind): Int? =
    when (kind) {
        ChangeKind.NOTICE -> R.string.update_kind_notice
        ChangeKind.SECURITY -> R.string.update_kind_security
        ChangeKind.NEW -> R.string.update_kind_new
        ChangeKind.IMPROVED -> R.string.update_kind_improved
        ChangeKind.FIXED -> R.string.update_kind_fixed
        ChangeKind.OTHER -> null
    }

/** Settings → Updates: the switches, where the check is, and "Check now". */
@Composable
fun UpdateSettings(flow: UpdateFlow) {
    val updater = flow.updater
    val state by updater.state.collectAsStateWithLifecycle()
    val choices by updater.choices.collectAsStateWithLifecycle()
    SwitchRow(
        title = stringResource(R.string.settings_update_check),
        checked = choices.autoCheck,
        onChange = updater::setAutoCheck,
        body = stringResource(R.string.settings_update_check_body),
    )
    // Before Android 12 every update is confirmed.
    if (choices.canInstallItself) {
        SwitchRow(
            title = stringResource(R.string.settings_update_auto),
            checked = choices.autoCheck && choices.autoInstall,
            onChange = { on -> if (on) flow.turnOnAutoInstall() else updater.setAutoInstall(false) },
            body = stringResource(R.string.settings_update_auto_body),
            enabled = choices.autoCheck,
        )
        if (choices.autoCheck && choices.autoInstall && !choices.canInstall) {
            val context = LocalContext.current
            Note(NoteTone.Warning, stringResource(R.string.update_permission_missing))
            SecondaryButton(
                stringResource(R.string.update_permission_open),
                onClick = { runCatching { context.startActivity(AndroidUpdateSystem.installSettings(context)) } },
            )
        }
    }
    HorizontalDivider(Modifier.padding(vertical = 8.dp), color = MaterialTheme.colorScheme.outlineVariant)
    Text(
        when (val current = state) {
            UpdateState.Idle -> stringResource(R.string.update_idle)
            UpdateState.Checking -> stringResource(R.string.update_checking)
            UpdateState.UpToDate -> stringResource(R.string.update_up_to_date)
            is UpdateState.Available -> stringResource(R.string.update_available, current.update.version)
            is UpdateState.Downloading -> stringResource(R.string.update_downloading, current.update.version)
            is UpdateState.Installing -> stringResource(R.string.update_installing, current.update.version)
            is UpdateState.Failed -> stringResource(failureTitle(current))
        },
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        // Said again when it changes after "Check now".
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
    )
    val available = (state as? UpdateState.Available)?.update
    when {
        available != null ->
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SecondaryButton(stringResource(R.string.update_whats_new), onClick = { flow.whatsNew = available })
                SecondaryButton(stringResource(R.string.update_update), onClick = { flow.start(available) })
            }
        // The way out when Android's question was left (UpdateBanner has it too).
        state is UpdateState.Installing ->
            SecondaryButton(stringResource(R.string.update_cancel), onClick = updater::cancelInstall)
        else ->
            SecondaryButton(
                stringResource(R.string.settings_update_check_now),
                onClick = updater::check,
                enabled = state !is UpdateState.Checking && state !is UpdateState.Downloading,
            )
    }
}
