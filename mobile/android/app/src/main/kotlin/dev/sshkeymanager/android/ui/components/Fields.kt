package dev.sshkeymanager.android.ui.components

import android.text.InputType
import android.view.inputmethod.EditorInfo
import android.view.KeyEvent
import android.view.inputmethod.InputConnection
import android.view.inputmethod.InputConnectionWrapper
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.contextmenu.data.TextContextMenuKeys
import androidx.compose.foundation.text.contextmenu.modifier.filterTextContextMenuComponents
import androidx.compose.foundation.text.input.KeyboardActionHandler
import androidx.compose.foundation.text.input.TextFieldLineLimits
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.TextObfuscationMode
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedSecureTextField
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.isCtrlPressed
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.PlatformTextInputMethodRequest
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.copyText
import androidx.compose.ui.semantics.cutText
import androidx.compose.ui.semantics.editableText
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.intl.LocaleList
import androidx.compose.ui.unit.dp
import dev.sshkeymanager.android.R

/**
 * What counts as using the app inside dialogs, sheets and menus, which
 * have windows of their own: the activity only sees touches in its own.
 */
val LocalUse = staticCompositionLocalOf<() -> Unit> { {} }

/** Counts every touch inside as using the app (for locking after a while without use). */
fun Modifier.countsAsUse(touch: () -> Unit): Modifier =
    pointerInput(touch) {
        awaitPointerEventScope {
            while (true) {
                awaitPointerEvent(PointerEventPass.Initial)
                touch()
            }
        }
    }

/**
 * Keeps the keyboard from learning what is typed anywhere inside: every
 * text field gets `IME_FLAG_NO_PERSONALIZED_LEARNING` (no learned words, no
 * typing history kept by the keyboard), and a password field also gets
 * `TYPE_TEXT_FLAG_NO_SUGGESTIONS`. The whole app is a vault, so this wraps
 * all of it. What the keyboard types counts as using the app (`onInput`):
 * it reaches the field without touching the activity.
 */
@Composable
fun NoKeyboardLearning(onInput: () -> Unit, content: @Composable () -> Unit) {
    InterceptPlatformTextInput(
        interceptor = { request, nextHandler ->
            nextHandler.startInputMethod(
                object : PlatformTextInputMethodRequest by request {
                    override fun createInputConnection(outAttributes: EditorInfo): InputConnection {
                        val connection = request.createInputConnection(outAttributes)
                        privateEditorInfo(outAttributes)
                        return Typing(connection, onInput)
                    }
                },
            )
        },
        content = content,
    )
}

/** Tells `onInput` about everything the keyboard does to the field. */
private class Typing(target: InputConnection, private val onInput: () -> Unit) : InputConnectionWrapper(target, false) {
    override fun commitText(text: CharSequence?, newCursorPosition: Int): Boolean {
        onInput()
        return super.commitText(text, newCursorPosition)
    }

    override fun setComposingText(text: CharSequence?, newCursorPosition: Int): Boolean {
        onInput()
        return super.setComposingText(text, newCursorPosition)
    }

    override fun deleteSurroundingText(beforeLength: Int, afterLength: Int): Boolean {
        onInput()
        return super.deleteSurroundingText(beforeLength, afterLength)
    }

    override fun sendKeyEvent(event: KeyEvent?): Boolean {
        onInput()
        return super.sendKeyEvent(event)
    }

    override fun performEditorAction(editorAction: Int): Boolean {
        onInput()
        return super.performEditorAction(editorAction)
    }
}

/** Adds the flags [NoKeyboardLearning] sets to what a text field asked for. */
fun privateEditorInfo(info: EditorInfo) {
    info.imeOptions = info.imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
    val variation = info.inputType and InputType.TYPE_MASK_VARIATION
    val password =
        variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
            variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD ||
            variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
    if (password) {
        info.inputType = (info.inputType or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS) and
            InputType.TYPE_TEXT_FLAG_AUTO_CORRECT.inv()
    }
}

/**
 * A field for a secret: a master password, a password, a 2FA secret. Hidden
 * until the user shows it; a password keyboard, no autocorrect, no
 * suggestions, nothing to copy out of it.
 */
@Composable
fun SecretField(
    state: TextFieldState,
    label: String,
    modifier: Modifier = Modifier,
    supportingText: String? = null,
    error: String? = null,
    enabled: Boolean = true,
    imeAction: ImeAction = ImeAction.Done,
    onImeAction: KeyboardActionHandler? = null,
) {
    var shown by remember { mutableStateOf(false) }
    OutlinedSecureTextField(
        state = state,
        // What accessibility services read: dots, as Android's own password
        // fields report, not the text (Compose would hand it over as is).
        modifier =
            modifier.fillMaxWidth().semantics {
                editableText = AnnotatedString(MASK.repeat(state.text.length))
            },
        enabled = enabled,
        label = { Text(label) },
        supportingText = (error ?: supportingText)?.let { { Text(it) } },
        isError = error != null,
        textObfuscationMode = if (shown) TextObfuscationMode.Visible else TextObfuscationMode.Hidden,
        keyboardOptions =
            KeyboardOptions(
                keyboardType = KeyboardType.Password,
                autoCorrectEnabled = false,
                imeAction = imeAction,
            ),
        onKeyboardAction = onImeAction,
        trailingIcon = {
            val description = stringResource(if (shown) R.string.action_hide else R.string.action_show, label)
            val stateText = stringResource(if (shown) R.string.state_shown else R.string.state_hidden)
            IconButton(
                onClick = { shown = !shown },
                modifier = Modifier.semantics { stateDescription = stateText },
            ) {
                Icon(
                    painter = painterResource(if (shown) R.drawable.ic_visibility_off else R.drawable.ic_visibility),
                    contentDescription = description,
                )
            }
        },
    )
}

private const val MASK = "\u2022"

/**
 * A new master password, typed twice, with how strong it is; `onDone` on the
 * keyboard's last action. What is wrong with it: [newMasterProblem].
 */
@Composable
fun NewMasterFields(
    master: TextFieldState,
    repeat: TextFieldState,
    /** zxcvbn's score of what is typed, 0 to 4. */
    strength: (CharSequence) -> Int,
    enabled: Boolean,
    onDone: () -> Unit,
    /** Whether it takes the place of another one. */
    replacing: Boolean = false,
) {
    SecretField(
        state = master,
        label = stringResource(if (replacing) R.string.field_master_new else R.string.field_master),
        enabled = enabled,
        imeAction = ImeAction.Next,
    )
    val text = master.text
    val score = remember(text) { strength(text) }
    if (text.isNotEmpty()) {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            StrengthMeter(score)
            Text(
                text =
                    if (score < 3) {
                        stringResource(R.string.setup_weak)
                    } else {
                        stringResource(R.string.generator_strength, stringResource(strengthLabel(score)))
                    },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
    SecretField(
        state = repeat,
        label = stringResource(R.string.field_master_repeat),
        enabled = enabled,
        onImeAction = { onDone() },
    )
}

/** What keeps the new master password in [NewMasterFields] from being set, if anything. */
@StringRes
fun newMasterProblem(master: TextFieldState, repeat: TextFieldState): Int? =
    when {
        master.text.isEmpty() -> R.string.setup_empty
        !master.text.contentEquals(repeat.text) -> R.string.setup_mismatch
        else -> null
    }

/**
 * The vault's recovery key: shown while it is typed, over as many lines as
 * it takes, to be compared with the copy the user kept. Otherwise as
 * [SecretField]: a password keyboard, no suggestions, nothing to copy out of
 * it, dots for accessibility services. The keyboard is asked for Latin
 * letters, which a key is made of: Cyrillic ones that look the same don't
 * open the vault. Not for capitals: a key goes in any case, but a KeePass
 * file's password, which opens a vault brought from one, doesn't.
 */
@Composable
fun RecoveryKeyField(
    state: TextFieldState,
    isError: Boolean,
    enabled: Boolean,
    imeAction: ImeAction,
    onImeAction: KeyboardActionHandler? = null,
) {
    val style = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace)
    OutlinedTextField(
        state = state,
        modifier =
            Modifier
                .fillMaxWidth()
                .nothingToCopy(state)
                .semantics { editableText = AnnotatedString(MASK.repeat(state.text.length)) },
        enabled = enabled,
        textStyle = style,
        label = { Text(stringResource(R.string.field_recovery_key)) },
        placeholder = { Text(stringResource(R.string.recovery_key_placeholder), style = style) },
        isError = isError,
        keyboardOptions =
            KeyboardOptions(
                keyboardType = KeyboardType.Password,
                autoCorrectEnabled = false,
                imeAction = imeAction,
                hintLocales = LocaleList("en"),
            ),
        onKeyboardAction = onImeAction,
        lineLimits = TextFieldLineLimits.MultiLine(),
    )
}

/**
 * Keeps what a field shows from being copied or cut out of it, as Compose
 * does for its secure fields, which have one line only: from the menu of
 * selected text (and what other apps add to it), with keys, and by
 * accessibility services.
 */
private fun Modifier.nothingToCopy(state: TextFieldState): Modifier =
    filterTextContextMenuComponents { it.key == TextContextMenuKeys.PasteKey || it.key == TextContextMenuKeys.SelectAllKey }
        .onPreviewKeyEvent { event ->
            when (event.key) {
                Key.Copy, Key.Cut -> true
                Key.C, Key.X, Key.Insert, Key.NumPadInsert -> event.isCtrlPressed
                else -> false
            }
        }.semantics {
            if (!state.selection.collapsed) {
                copyText { false }
                cutText { false }
            }
        }

/** A plain field of an entry: title, user name, website, notes. */
@Composable
fun PlainField(
    state: TextFieldState,
    label: String,
    modifier: Modifier = Modifier,
    placeholder: String? = null,
    supportingText: String? = null,
    error: String? = null,
    keyboardType: KeyboardType = KeyboardType.Text,
    capitalization: KeyboardCapitalization = KeyboardCapitalization.None,
    singleLine: Boolean = true,
    imeAction: ImeAction = ImeAction.Next,
) {
    OutlinedTextField(
        state = state,
        modifier = modifier.fillMaxWidth(),
        label = { Text(label) },
        placeholder = placeholder?.let { { Text(it) } },
        supportingText = (error ?: supportingText)?.let { { Text(it) } },
        isError = error != null,
        keyboardOptions =
            KeyboardOptions(
                keyboardType = keyboardType,
                capitalization = capitalization,
                autoCorrectEnabled = keyboardType == KeyboardType.Text && !singleLine,
                imeAction = if (singleLine) imeAction else ImeAction.Default,
            ),
        lineLimits = if (singleLine) TextFieldLineLimits.SingleLine else TextFieldLineLimits.MultiLine(minHeightInLines = 3),
    )
}
