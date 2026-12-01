package dev.sshkeymanager.android.terminal

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.clipboard.Clipboard
import dev.sshkeymanager.android.ui.components.Heading
import dev.sshkeymanager.android.ui.components.ScreenColumn
import dev.sshkeymanager.android.ui.components.SecondaryButton
import dev.sshkeymanager.android.ui.components.VaultTopBar
import dev.sshkeymanager.android.ui.theme.SecretTextStyle
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The phone's key as the screen shows it: `null` while Keystore is asked. */
class PhoneKeyViewModel(private val keys: PhoneKeys, private val io: CoroutineDispatcher) : ViewModel() {
    private val mutableState = MutableStateFlow<PhoneKeyState?>(null)
    val state: StateFlow<PhoneKeyState?> = mutableState.asStateFlow()

    /** Keystore failed in a way the screen can't help with. */
    private val mutableFailed = MutableStateFlow(false)
    val failed: StateFlow<Boolean> = mutableFailed.asStateFlow()

    init {
        refresh()
    }

    /** Asks Keystore again (the user may have set a screen lock meanwhile). */
    fun refresh() = run { keys.state() }

    /** Makes the key now, rather than on the first connection. */
    fun create() = run { keys.create() }

    /** Drops a key Keystore invalidated and makes a new one. */
    fun renew() =
        run {
            keys.delete()
            keys.create()
        }

    private fun run(work: () -> PhoneKeyState) {
        viewModelScope.launch {
            try {
                mutableState.value = withContext(io) { work() }
                mutableFailed.value = false
            } catch (error: CancellationException) {
                throw error
            } catch (_: Exception) {
                mutableFailed.value = true
            }
        }
    }
}

/**
 * This phone's SSH key: the line to put in a server's `authorized_keys`,
 * to copy or share, until a computer can put it there itself (step J of
 * docs/mobile.md). The key itself never leaves Keystore.
 */
@Composable
fun PhoneKeyScreen(viewModel: PhoneKeyViewModel, clipboard: Clipboard, onBack: () -> Unit) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val failed by viewModel.failed.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val copied = stringResource(R.string.phone_key_copied)
    val label = stringResource(R.string.phone_key_title)
    val shareTitle = stringResource(R.string.phone_key_share)
    Scaffold(
        topBar = { VaultTopBar(title = stringResource(R.string.phone_key_title), onBack = onBack) },
        snackbarHost = { SnackbarHost(snackbar) },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        ScreenColumn(Modifier.padding(padding), spacing = 20) {
            when (val key = state) {
                null -> Unit
                is PhoneKeyState.Ready -> {
                    Heading(stringResource(R.string.phone_key_ready_title), stringResource(R.string.phone_key_ready_body))
                    KeyCard(key)
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxWidth()) {
                        Button(
                            onClick = {
                                // A public key: no secret, so not marked sensitive nor cleared.
                                clipboard.copy(label, key.publicKey, secret = false)
                                scope.launch { snackbar.showSnackbar(copied) }
                            },
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        ) { Text(stringResource(R.string.phone_key_copy)) }
                        SecondaryButton(
                            stringResource(R.string.phone_key_share),
                            onClick = {
                                val send =
                                    Intent(Intent.ACTION_SEND)
                                        .setType("text/plain")
                                        .putExtra(Intent.EXTRA_TEXT, key.publicKey)
                                context.startActivity(Intent.createChooser(send, shareTitle))
                            },
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Text(
                        stringResource(R.string.phone_key_how),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                PhoneKeyState.NotMade -> {
                    Heading(stringResource(R.string.phone_key_none_title), stringResource(R.string.phone_key_none_body))
                    Button(onClick = viewModel::create, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                        Text(stringResource(R.string.phone_key_make))
                    }
                }
                PhoneKeyState.NoScreenLock, PhoneKeyState.NoFingerprint -> {
                    val noLock = key == PhoneKeyState.NoScreenLock
                    Heading(
                        stringResource(if (noLock) R.string.phone_key_no_lock_title else R.string.phone_key_no_fingerprint_title),
                        stringResource(if (noLock) R.string.phone_key_no_lock_body else R.string.phone_key_no_fingerprint_body),
                    )
                    Button(
                        onClick = { context.startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS)) },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.phone_key_open_settings)) }
                    SecondaryButton(stringResource(R.string.phone_key_check_again), onClick = viewModel::refresh)
                }
                PhoneKeyState.Invalidated -> {
                    Heading(stringResource(R.string.phone_key_invalidated_title), stringResource(R.string.phone_key_invalidated_body))
                    Button(onClick = viewModel::renew, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                        Text(stringResource(R.string.phone_key_make_new))
                    }
                }
            }
            if (failed) {
                Text(stringResource(R.string.phone_key_failed), color = MaterialTheme.colorScheme.error)
            }
        }
    }
}

@Composable
private fun KeyCard(key: PhoneKeyState.Ready) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            SelectionContainer {
                Text(
                    key.publicKey,
                    style = SecretTextStyle.copy(fontSize = MaterialTheme.typography.bodySmall.fontSize, lineHeight = MaterialTheme.typography.bodySmall.lineHeight),
                )
            }
            Fingerprint(stringResource(R.string.fingerprint_label, "ECDSA P-256"), key.fingerprint)
        }
    }
}
