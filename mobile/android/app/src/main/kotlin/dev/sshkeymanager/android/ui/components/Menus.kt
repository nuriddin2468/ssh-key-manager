package dev.sshkeymanager.android.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Box
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

/** One item of a menu. */
class MenuItem(val label: String, val onClick: () -> Unit)

/** A menu of [items] under its [anchor], which opens it. Open, it counts as using the vault. */
@Composable
fun Menu(items: List<MenuItem>, anchor: @Composable (open: () -> Unit) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box {
        anchor { open = true }
        DropdownMenu(
            expanded = open,
            onDismissRequest = { open = false },
            modifier = Modifier.countsAsUse(LocalUse.current),
            // In the dark theme a shadow alone doesn't tell it from the cards under it.
            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        ) {
            items.forEach { item ->
                DropdownMenuItem(
                    text = { Text(item.label) },
                    onClick = {
                        open = false
                        item.onClick()
                    },
                )
            }
        }
    }
}

/** The ⋮ with a screen's or a row's other actions; [description] is what a screen reader says of it. */
@Composable
fun OverflowMenu(description: String, items: List<MenuItem>, enabled: Boolean = true) {
    Menu(items) { open ->
        IconButton(onClick = open, enabled = enabled) { Icon(Icons.Filled.MoreVert, contentDescription = description) }
    }
}
