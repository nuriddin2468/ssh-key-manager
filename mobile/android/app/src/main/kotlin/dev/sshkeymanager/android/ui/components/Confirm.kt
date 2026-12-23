package dev.sshkeymanager.android.ui.components

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.biometric.FingerprintException
import dev.sshkeymanager.android.biometric.PromptException
import dev.sshkeymanager.android.biometric.PromptText
import kotlinx.coroutines.launch

/**
 * How this user confirms what only they may do (giving the vault to a new
 * computer, marking a device lost): with the fingerprint, if fingerprint
 * unlock is on (`withFingerprint` shows the prompt with `text` and hands the
 * key Keystore released to `use`), or the master password.
 */
class UserConfirm(
    val fingerprint: Boolean,
    val withFingerprint: suspend (text: PromptText, use: (slotId: String, key: ByteArray) -> Unit) -> Unit,
)

/**
 * The user's yes, for the core to check: the fingerprint's button, and the
 * master password. `title` is what the fingerprint prompt says it confirms;
 * `error` why the last yes didn't count. `onKey`'s key is wiped after the
 * call: it copies what it keeps.
 */
@Composable
fun ConfirmFields(
    confirm: UserConfirm,
    title: String,
    error: String?,
    onKey: (slotId: String, key: ByteArray) -> Unit,
    onPassword: (String) -> Unit,
    enabled: Boolean = true,
) {
    val scope = rememberCoroutineScope()
    val password = rememberTextFieldState()
    var promptFailed by remember { mutableStateOf(false) }
    val prompt = PromptText(title, subtitle = null, cancel = stringResource(R.string.confirm_prompt_master))
    (if (promptFailed) stringResource(R.string.confirm_prompt_failed) else error)?.let { ErrorText(it) }
    if (confirm.fingerprint) {
        Button(
            onClick = {
                promptFailed = false
                scope.launch {
                    try {
                        confirm.withFingerprint(prompt, onKey)
                    } catch (failure: PromptException) {
                        // Closed by the user, for the master password say: nothing failed.
                        promptFailed = failure.reason != PromptException.Reason.CANCELLED
                    } catch (_: FingerprintException) {
                        promptFailed = true
                    }
                }
            },
            enabled = enabled,
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) { Text(stringResource(R.string.confirm_fingerprint)) }
    }
    val send = {
        if (password.text.isNotEmpty()) {
            promptFailed = false
            onPassword(password.text.toString())
            password.clearText()
        }
    }
    SecretField(password, stringResource(R.string.confirm_master), enabled = enabled, onImeAction = { send() })
    SecondaryButton(stringResource(R.string.confirm_with_master), onClick = send, enabled = enabled && password.text.isNotEmpty())
}
