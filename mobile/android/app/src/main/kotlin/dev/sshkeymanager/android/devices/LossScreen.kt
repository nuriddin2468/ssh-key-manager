package dev.sshkeymanager.android.devices

import android.text.format.DateUtils
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectableGroup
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.DeviceKnown
import dev.sshkeymanager.android.core.LossAnswer
import dev.sshkeymanager.android.ui.AppSnackbarHost
import dev.sshkeymanager.android.ui.components.ChoiceRow
import dev.sshkeymanager.android.ui.components.ConfirmFields
import dev.sshkeymanager.android.ui.components.Heading
import dev.sshkeymanager.android.ui.components.ScreenColumn
import dev.sshkeymanager.android.ui.components.UserConfirm
import dev.sshkeymanager.android.ui.components.VaultTopBar
import java.time.Instant

/** What the user answers a question about a lost device with. */
internal class LossAnswers(
    val onKeepBoth: () -> Unit,
    val onKey: (lost: LossAnswer, slotId: String, key: ByteArray) -> Unit,
    val onPassword: (lost: LossAnswer, password: String) -> Unit,
    val onLater: () -> Unit,
)

/**
 * Another of the user's devices says that one is lost. This user is asked
 * once which one really is, before the phone takes it: only they know.
 * Marking one lost takes the fingerprint or the master password.
 */
@Composable
internal fun LossScreen(loss: LossState, confirm: UserConfirm, answers: LossAnswers) {
    val device = loss.question.device
    val by = loss.question.by
    var answer by rememberSaveable(device.key, by.key) { mutableStateOf<LossAnswer?>(null) }
    BackHandler(onBack = answers.onLater)
    Scaffold(
        snackbarHost = { AppSnackbarHost() },
        containerColor = MaterialTheme.colorScheme.background,
        topBar = { VaultTopBar(stringResource(R.string.devices_title), onBack = answers.onLater) },
    ) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 16) {
            Heading(stringResource(R.string.loss_title, device.name), stringResource(R.string.loss_body, by.name))
            Column(Modifier.selectableGroup()) {
                val choice: @Composable (LossAnswer, String, String) -> Unit = { value, label, hint ->
                    ChoiceRow(label, selected = answer == value, enabled = !loss.sending, hint = hint) { answer = value }
                }
                choice(LossAnswer.DEVICE, stringResource(R.string.loss_is_lost, device.name), origin(device))
                choice(LossAnswer.BY, stringResource(R.string.loss_is_lost, by.name), origin(by))
                choice(LossAnswer.NEITHER, stringResource(R.string.loss_neither), stringResource(R.string.loss_neither_hint))
            }
            when (val chosen = answer) {
                null -> {}
                LossAnswer.NEITHER ->
                    Button(
                        onClick = answers.onKeepBoth,
                        enabled = !loss.sending,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.loss_keep)) }
                LossAnswer.DEVICE, LossAnswer.BY -> {
                    val lost = if (chosen == LossAnswer.DEVICE) device else by
                    Text(stringResource(R.string.loss_effect, lost.name), style = MaterialTheme.typography.bodyMedium)
                    ConfirmFields(
                        confirm = confirm,
                        title = stringResource(R.string.loss_prompt_title, promptName(lost)),
                        error = loss.error?.let { stringResource(it) },
                        onKey = { slotId, key -> answers.onKey(chosen, slotId, key) },
                        onPassword = { answers.onPassword(chosen, it) },
                        enabled = !loss.sending,
                    )
                }
            }
        }
    }
}

/** The device as the system's prompt names it, where no [origin] shows: by its first name too, if it goes by another now. */
@Composable
internal fun promptName(device: DeviceKnown): String =
    device.firstName?.let { stringResource(R.string.loss_first_now, it, device.name) } ?: device.name

/** The day of a moment the core gave, as the phone's settings write it. */
@Composable
internal fun dayOf(moment: String): String {
    val context = LocalContext.current
    return runCatching {
        DateUtils.formatDateTime(
            context,
            Instant.parse(moment).toEpochMilli(),
            DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_YEAR or DateUtils.FORMAT_ABBREV_MONTH,
        )
    }.getOrDefault(moment)
}

/** How this phone knows a device: what tells it from one that only took its name. */
@Composable
internal fun origin(device: DeviceKnown): String {
    val kind = stringResource(if (device.phone) R.string.devices_phone else R.string.loss_computer)
    val date = dayOf(device.since)
    val from = device.from
    val origin =
        when {
            // Removed before this phone had the vault: nothing says when it came.
            device.since.isEmpty() -> kind
            from != null -> stringResource(R.string.loss_came_from, kind, from, date)
            device.addedHere -> stringResource(R.string.loss_added_here, kind, date)
            else -> stringResource(R.string.loss_in_vault, kind, date)
        }
    return device.firstName?.let { stringResource(R.string.loss_first_name, origin, it) } ?: origin
}
