package dev.sshkeymanager.android.terminal

import android.view.KeyEvent
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.sshkeymanager.android.R

/**
 * Ctrl and Alt of the extra keys: tapped, each holds for the next key the
 * terminal gets, then lets go, as on Termux.
 */
@Stable
class ModifierKeys {
    var ctrl by mutableStateOf(false)
    var alt by mutableStateOf(false)

    /** Whether Ctrl is held for this key; it lets go. */
    fun takeCtrl(): Boolean = ctrl.also { ctrl = false }

    fun takeAlt(): Boolean = alt.also { alt = false }
}

/** What an extra key sends: a key the terminal maps (arrows, Esc, Tab), or a character. */
sealed interface ExtraKey {
    val label: String

    data class Code(override val label: String, val keyCode: Int, val description: Int) : ExtraKey

    data class Char(override val label: String, val codePoint: Int) : ExtraKey

    companion object {
        /** The keys a phone's keyboard lacks or hides, for a shell. */
        val ROW: List<ExtraKey> =
            listOf(
                Code("Esc", KeyEvent.KEYCODE_ESCAPE, R.string.key_escape),
                Code("Tab", KeyEvent.KEYCODE_TAB, R.string.key_tab),
                Code("←", KeyEvent.KEYCODE_DPAD_LEFT, R.string.key_left),
                Code("↑", KeyEvent.KEYCODE_DPAD_UP, R.string.key_up),
                Code("↓", KeyEvent.KEYCODE_DPAD_DOWN, R.string.key_down),
                Code("→", KeyEvent.KEYCODE_DPAD_RIGHT, R.string.key_right),
                Char("|", '|'.code),
                Char("~", '~'.code),
                Char("/", '/'.code),
                Char("-", '-'.code),
            )
    }
}

/**
 * The row of extra keys under the terminal: Ctrl and Alt (toggles, read by
 * the next key), then [ExtraKey.ROW]. It scrolls sideways when the screen is
 * narrow. Each key is at least 48 dp by 48 dp.
 */
@Composable
fun ExtraKeysRow(modifiers: ModifierKeys, onKey: (ExtraKey) -> Unit, modifier: Modifier = Modifier) {
    Surface(color = MaterialTheme.colorScheme.surfaceContainer, modifier = modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 4.dp, vertical = 2.dp),
            horizontalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Toggle("Ctrl", stringResource(R.string.key_ctrl), modifiers.ctrl) { modifiers.ctrl = it }
            Toggle("Alt", stringResource(R.string.key_alt), modifiers.alt) { modifiers.alt = it }
            ExtraKey.ROW.forEach { key ->
                val description = (key as? ExtraKey.Code)?.let { stringResource(it.description) }
                Key(key.label, description) { onKey(key) }
            }
        }
    }
}

@Composable
private fun Key(label: String, description: String?, onClick: () -> Unit) {
    Surface(
        onClick = onClick,
        shape = MaterialTheme.shapes.small,
        color = MaterialTheme.colorScheme.surfaceContainerHighest,
        modifier =
            Modifier
                .height(KEY_HEIGHT)
                .widthIn(min = 48.dp)
                .semantics { if (description != null) contentDescription = description },
    ) {
        Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(horizontal = 10.dp)) {
            // Arrows draw small in a monospace font: a size up, to match the letters.
            val arrow = label.length == 1 && label[0] in ARROWS
            Text(
                label,
                fontFamily = FontFamily.Monospace,
                style = if (arrow) MaterialTheme.typography.titleLarge else MaterialTheme.typography.titleSmall,
            )
        }
    }
}

@Composable
private fun Toggle(label: String, description: String, on: Boolean, onChange: (Boolean) -> Unit) {
    val colors = MaterialTheme.colorScheme
    Box(
        contentAlignment = Alignment.Center,
        modifier =
            Modifier
                .height(KEY_HEIGHT)
                .widthIn(min = 56.dp)
                .clip(MaterialTheme.shapes.small)
                .background(if (on) colors.primary else colors.surfaceContainerHighest)
                .toggleable(value = on, role = Role.Switch, onValueChange = onChange)
                .semantics {
                    contentDescription = description
                    role = Role.Switch
                }.padding(horizontal = 10.dp),
    ) {
        Text(
            label,
            fontFamily = FontFamily.Monospace,
            style = MaterialTheme.typography.titleSmall,
            color = if (on) colors.onPrimary else colors.onSurface,
        )
    }
}

private const val ARROWS = "←↑↓→"

/** Every key the same height, whatever its label: the touch target's minimum. */
private val KEY_HEIGHT = 48.dp
