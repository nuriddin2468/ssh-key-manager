package dev.sshkeymanager.android.unlock

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.input.KeyboardActionHandler
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.biometric.PromptText
import dev.sshkeymanager.android.biometric.Prompter
import dev.sshkeymanager.android.ui.components.AppTile
import dev.sshkeymanager.android.ui.components.BusyButton
import dev.sshkeymanager.android.ui.components.ErrorText
import dev.sshkeymanager.android.ui.components.Heading
import dev.sshkeymanager.android.ui.components.NewMasterFields
import dev.sshkeymanager.android.ui.components.RecoveryKeyField
import dev.sshkeymanager.android.ui.components.ScreenColumn
import dev.sshkeymanager.android.ui.components.SecondaryButton
import dev.sshkeymanager.android.ui.components.SecretField
import dev.sshkeymanager.android.vault.FingerprintState
import dev.sshkeymanager.android.vault.LockReason
import dev.sshkeymanager.android.vault.VaultState

/** What the fingerprint prompt says when it opens the vault. */
@Composable
fun unlockPromptText() =
    PromptText(
        title = stringResource(R.string.prompt_unlock_title),
        subtitle = null,
        cancel = stringResource(R.string.unlock_use_master),
    )

@Composable
fun UnlockScreen(locked: VaultState.Locked, viewModel: UnlockViewModel, prompter: Prompter) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val promptText = unlockPromptText()
    val ready = locked.fingerprint == FingerprintState.READY
    val recovery = state.recovery ?: Recovery.NEW_MASTER.takeIf { locked.recoveryOnly }
    // The prompt comes up by itself, unless the user just locked the vault
    // or is typing the recovery key.
    LaunchedEffect(locked) {
        if (ready && recovery == null && locked.reason != LockReason.MANUAL) viewModel.unlockWithFingerprint(prompter, promptText)
    }
    if (recovery != null) {
        RecoveryScreen(recovery, locked.recoveryOnly, state, viewModel)
        return
    }
    Scaffold(containerColor = MaterialTheme.colorScheme.background) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 20) {
            AppTile()
            Heading(stringResource(R.string.unlock_title), stringResource(R.string.unlock_body))
            when (locked.fingerprint) {
                FingerprintState.AFTER_RESTART -> Note(stringResource(R.string.unlock_after_restart))
                FingerprintState.WEEKLY -> Note(stringResource(R.string.unlock_weekly))
                FingerprintState.CHANGED -> Note(stringResource(R.string.unlock_changed))
                FingerprintState.GONE -> Note(stringResource(R.string.unlock_gone))
                FingerprintState.OFF, FingerprintState.READY -> Unit
            }
            SecretField(
                state = viewModel.password,
                label = stringResource(R.string.field_master),
                enabled = !state.busy,
                onImeAction = { viewModel.unlock() },
            )
            state.error?.let { ErrorText(it.resolve()) }
            BusyButton(stringResource(R.string.unlock_action), onClick = viewModel::unlock, busy = state.busy)
            if (ready) {
                SecondaryButton(
                    text = stringResource(R.string.unlock_fingerprint),
                    onClick = { viewModel.unlockWithFingerprint(prompter, promptText) },
                    enabled = !state.busy,
                )
            }
            Link(
                text = stringResource(if (state.mismatch) R.string.unlock_use_recovery else R.string.unlock_forgot),
                onClick = viewModel::useRecoveryKey,
                enabled = !state.busy,
            )
        }
    }
}

/**
 * The recovery key in place of the master password, and a new master
 * password unless the one typed was right. `only`: there is no master
 * password to go back to.
 */
@Composable
private fun RecoveryScreen(recovery: Recovery, only: Boolean, state: UnlockState, viewModel: UnlockViewModel) {
    val known = recovery == Recovery.SAME_MASTER
    BackHandler(enabled = !only) { viewModel.useMasterPassword() }
    Scaffold(containerColor = MaterialTheme.colorScheme.background) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 20) {
            AppTile()
            Heading(
                stringResource(R.string.recover_title),
                stringResource(
                    when {
                        only -> R.string.recover_body_only
                        known -> R.string.recover_body_known
                        else -> R.string.recover_body
                    },
                ),
            )
            RecoveryKeyField(
                state = viewModel.recoveryKey,
                isError = state.wrongKey,
                enabled = !state.busy,
                imeAction = if (known) ImeAction.Done else ImeAction.Next,
                onImeAction = if (known) KeyboardActionHandler { viewModel.recover(recovery) } else null,
            )
            if (!known) {
                NewMasterFields(
                    master = viewModel.newMaster,
                    repeat = viewModel.repeat,
                    strength = viewModel::strength,
                    enabled = !state.busy,
                    onDone = { viewModel.recover(recovery) },
                    replacing = true,
                )
            }
            state.error?.let { ErrorText(it.resolve()) }
            BusyButton(
                text = stringResource(if (known) R.string.unlock_action else R.string.recover_action),
                onClick = { viewModel.recover(recovery) },
                busy = state.busy,
            )
            if (!only) {
                Link(stringResource(R.string.unlock_use_master), onClick = viewModel::useMasterPassword, enabled = !state.busy)
            }
        }
    }
}

/** Another way in, under the buttons. */
@Composable
private fun ColumnScope.Link(text: String, onClick: () -> Unit, enabled: Boolean) {
    TextButton(
        onClick = onClick,
        enabled = enabled,
        modifier = Modifier.align(Alignment.CenterHorizontally).heightIn(min = 48.dp),
    ) {
        Text(text, textAlign = TextAlign.Center)
    }
}

/** Why the fingerprint can't open the vault now: a quiet notice, not an error. */
@Composable
private fun Note(text: String) {
    Row(
        modifier =
            Modifier
                .fillMaxWidth()
                .clip(MaterialTheme.shapes.medium)
                .background(MaterialTheme.colorScheme.surfaceContainer)
                .border(1.dp, MaterialTheme.colorScheme.outlineVariant, MaterialTheme.shapes.medium)
                .padding(16.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(Icons.Outlined.Info, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
        Text(text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
    }
}
