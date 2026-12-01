package dev.sshkeymanager.android.terminal

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.CancellationException
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.biometric.PromptException
import dev.sshkeymanager.android.biometric.PromptText
import dev.sshkeymanager.android.core.SshAuthMethod
import dev.sshkeymanager.android.core.SshAuthPrompt
import dev.sshkeymanager.android.core.SshPromptKind
import dev.sshkeymanager.android.core.SshUnknownHost
import dev.sshkeymanager.android.ui.components.LocalUse
import dev.sshkeymanager.android.ui.components.PlainField
import dev.sshkeymanager.android.ui.components.SecretField
import dev.sshkeymanager.android.ui.components.countsAsUse
import dev.sshkeymanager.android.ui.theme.SecretTextStyle

/**
 * Shows the first question a connection waits on, whichever session asks:
 * a dialog for a server key, a password or a user name, and the system's
 * prompt for the phone's key. The dialogs never close by tapping outside
 * them: a connection waits on the answer.
 */
@Composable
fun QuestionHost(sessions: TerminalSessions, prompter: KeyPrompter) {
    val waiting by sessions.questions.all.collectAsStateWithLifecycle()
    when (val question = waiting.firstOrNull()) {
        null -> Unit
        is Question.UnknownHost -> UnknownHostDialog(question)
        is Question.SignIn -> SignInDialog(question)
        is Question.UserName -> UserNameDialog(question)
        is Question.ConfirmKey -> ConfirmKey(question, prompter)
    }
}

private val Modal = DialogProperties(dismissOnClickOutside = false)

@Composable
private fun UnknownHostDialog(question: Question.UnknownHost) {
    val host = question.host
    AlertDialog(
        onDismissRequest = { question.answer.complete(false) },
        properties = Modal,
        modifier = Modifier.countsAsUse(LocalUse.current),
        title = { Text(stringResource(R.string.unknown_host_title)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(stringResource(R.string.unknown_host_body, host.alias, where(host)))
                Fingerprint(stringResource(R.string.fingerprint_label, host.keyType), host.fingerprint)
                if (host.otherTypes.isNotEmpty()) {
                    Text(
                        stringResource(R.string.unknown_host_other_types, host.otherTypes.joinToString(", ")),
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                Text(stringResource(R.string.unknown_host_syncs), color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        },
        confirmButton = {
            TextButton(onClick = { question.answer.complete(true) }) { Text(stringResource(R.string.unknown_host_trust)) }
        },
        dismissButton = {
            TextButton(onClick = { question.answer.complete(false) }) { Text(stringResource(R.string.unknown_host_decline)) }
        },
    )
}

/** `web.example.com`, or `[web.example.com]:2222` as `known_hosts` names it. */
private fun where(host: SshUnknownHost): String = if (host.port.toInt() == 22) host.host else "${host.host}:${host.port}"

/** A key's fingerprint under its label, to compare with what the server's admin says. */
@Composable
fun Fingerprint(label: String, fingerprint: String, labelColor: Color = MaterialTheme.colorScheme.onSurfaceVariant) {
    Column(Modifier.semantics(mergeDescendants = true) {}) {
        Text(label, style = MaterialTheme.typography.labelMedium, color = labelColor)
        Text(
            fingerprint,
            style = SecretTextStyle.copy(fontSize = MaterialTheme.typography.bodyMedium.fontSize, lineHeight = MaterialTheme.typography.bodyMedium.lineHeight),
            // Read out as written, not as a word.
            modifier = Modifier.semantics { contentDescription = fingerprint.toList().joinToString(" ") },
        )
    }
}

@Composable
private fun SignInDialog(question: Question.SignIn) {
    val prompt = question.prompt
    val fields = remember(question) { prompt.prompts.map { TextFieldState() } }
    val submit = { question.answer.complete(fields.map { it.text.toString() }) }
    AlertDialog(
        onDismissRequest = { question.answer.complete(null) },
        properties = Modal,
        modifier = Modifier.countsAsUse(LocalUse.current),
        title = { Text(signInTitle(prompt)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                when {
                    prompt.savedRefused -> Text(stringResource(R.string.sign_in_saved_refused), color = MaterialTheme.colorScheme.error)
                    prompt.attempt > 1u -> Text(stringResource(R.string.sign_in_again), color = MaterialTheme.colorScheme.error)
                }
                if (prompt.instructions.isNotBlank()) Text(prompt.instructions.trim())
                prompt.prompts.forEachIndexed { i, item ->
                    val label = fieldLabel(item.kind, item.text)
                    val last = i == prompt.prompts.lastIndex
                    if (item.echo) {
                        PlainField(fields[i], label, imeAction = if (last) ImeAction.Done else ImeAction.Next)
                    } else {
                        SecretField(
                            fields[i],
                            label,
                            imeAction = if (last) ImeAction.Done else ImeAction.Next,
                            onImeAction = if (last) ({ submit() }) else null,
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { submit() }) { Text(stringResource(R.string.sign_in_action)) }
        },
        dismissButton = {
            TextButton(onClick = { question.answer.complete(null) }) { Text(stringResource(R.string.action_cancel)) }
        },
    )
}

@Composable
private fun signInTitle(prompt: SshAuthPrompt): String =
    when {
        prompt.method == SshAuthMethod.PASSWORD -> stringResource(R.string.sign_in_password_title, prompt.user, prompt.alias)
        prompt.name.isNotBlank() -> prompt.name.trim()
        else -> stringResource(R.string.sign_in_title, prompt.user, prompt.alias)
    }

/** A field's label: the app's words for a password or a code, the server's for anything else. */
@Composable
private fun fieldLabel(kind: SshPromptKind, text: String): String =
    when (kind) {
        SshPromptKind.PASSWORD -> stringResource(R.string.sign_in_password)
        SshPromptKind.ONE_TIME_CODE -> stringResource(R.string.sign_in_code)
        SshPromptKind.OTHER -> text.trim().trimEnd(':').ifBlank { stringResource(R.string.sign_in_answer) }
    }

@Composable
private fun UserNameDialog(question: Question.UserName) {
    val field = rememberTextFieldState()
    val submit = { question.answer.complete(field.text.toString()) }
    AlertDialog(
        onDismissRequest = { question.answer.complete(null) },
        properties = Modal,
        modifier = Modifier.countsAsUse(LocalUse.current),
        title = { Text(stringResource(R.string.user_name_title, question.alias)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(stringResource(R.string.user_name_body))
                PlainField(field, stringResource(R.string.user_name_label), imeAction = ImeAction.Done)
            }
        },
        confirmButton = {
            TextButton(onClick = { submit() }, enabled = field.text.isNotBlank()) { Text(stringResource(R.string.user_name_connect)) }
        },
        dismissButton = {
            TextButton(onClick = { question.answer.complete(null) }) { Text(stringResource(R.string.action_cancel)) }
        },
    )
}

/** The system's prompt for the phone's key: the fingerprint or the screen lock. */
@Composable
private fun ConfirmKey(question: Question.ConfirmKey, prompter: KeyPrompter) {
    val text =
        PromptText(
            title = stringResource(R.string.key_prompt_title, question.alias),
            subtitle = stringResource(R.string.key_prompt_subtitle, question.user, question.alias),
            cancel = stringResource(R.string.action_cancel),
        )
    LaunchedEffect(question) {
        try {
            question.answer.complete(prompter.authorize(question.signature, text))
        } catch (error: PromptException) {
            question.answer.completeExceptionally(error)
        } catch (error: CancellationException) {
            // The screen went; the next one shows the prompt again.
            throw error
        } catch (error: Exception) {
            // The system's prompt failed: that sign-in fails, not the app.
            question.answer.completeExceptionally(PromptException(PromptException.Reason.FAILED, error.javaClass.simpleName))
        }
    }
}
