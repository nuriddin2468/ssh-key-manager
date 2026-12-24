package dev.sshkeymanager.android.devices

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.OnlyHere
import dev.sshkeymanager.android.core.OnlyHereKind
import dev.sshkeymanager.android.ui.components.ConfirmFields
import dev.sshkeymanager.android.ui.components.Heading
import dev.sshkeymanager.android.ui.components.UserConfirm

/** How the user starts over on this phone, or doesn't. */
internal class StartOverAnswers(
    val onKey: (slotId: String, key: ByteArray) -> Unit,
    val onPassword: (String) -> Unit,
    val onCancel: () -> Unit,
)

/**
 * Before the user starts over on this phone: what goes, what of it no other
 * device has, and what to do after. It takes the fingerprint or the master
 * password.
 */
@Composable
internal fun StartOverScreen(start: StartOverState, confirm: UserConfirm, answers: StartOverAnswers) {
    DevicePage(onBack = answers.onCancel) {
        Heading(stringResource(R.string.start_over_title), stringResource(R.string.start_over_text))
        Section(stringResource(R.string.start_over_goes)) {
            Line(stringResource(R.string.start_over_goes_text))
            Line(stringResource(R.string.start_over_key))
        }
        if (start.onlyHere.isEmpty()) {
            Line(stringResource(R.string.start_over_elsewhere))
        } else {
            OnlyHereList(start.onlyHere)
        }
        val confirmed = stringResource(R.string.start_over_confirm)
        Section(confirmed) {
            ConfirmFields(
                confirm = confirm,
                title = confirmed,
                error = start.error?.let { stringResource(it) },
                onKey = answers.onKey,
                onPassword = answers.onPassword,
                enabled = !start.sending,
            )
        }
    }
}

/** What goes for good, by kind; the first of a long list until the user asks for the rest. */
@Composable
private fun OnlyHereList(items: List<OnlyHere>) {
    var all by rememberSaveable { mutableStateOf(items.size <= FIRST) }
    Section(stringResource(R.string.start_over_only, items.size)) {
        Muted(stringResource(R.string.start_over_only_hint))
        val shown = if (all) items else items.take(FIRST)
        shown.groupBy { it.kind }.forEach { (kind, ofKind) ->
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    stringResource(kind.label, items.count { it.kind == kind }),
                    style = MaterialTheme.typography.titleSmall,
                )
                ofKind.forEach { item ->
                    val title = item.title.ifEmpty { stringResource(R.string.start_over_untitled) }
                    Line(if (item.changed) stringResource(R.string.start_over_changed, title) else title)
                }
            }
        }
        if (!all) {
            TextButton(onClick = { all = true }, modifier = Modifier.heightIn(min = 48.dp)) {
                Text(stringResource(R.string.start_over_all, items.size))
            }
        }
    }
}

private const val FIRST = 10

private val OnlyHereKind.label: Int
    get() =
        when (this) {
            OnlyHereKind.LOGIN -> R.string.start_over_logins
            OnlyHereKind.ENVIRONMENT -> R.string.start_over_environments
            OnlyHereKind.SHARED -> R.string.start_over_shared
            OnlyHereKind.PROJECT -> R.string.start_over_projects
            OnlyHereKind.CONTACT -> R.string.start_over_contacts
        }
