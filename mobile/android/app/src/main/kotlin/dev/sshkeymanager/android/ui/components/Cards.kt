package dev.sshkeymanager.android.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.FlowRowScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp

/**
 * A card at the top of a list that offers something: a title, a line or
 * two, anything else (a progress bar), and its actions at the end, wrapping
 * onto another line when they don't fit (large fonts, longer languages).
 * The fingerprint offer and the update banner on the logins list, a lost
 * device on My devices, whose column has [margins] of its own. With [live], a
 * screen reader says the title and body again when they change.
 */
@Composable
fun ActionCard(
    title: String,
    body: String?,
    modifier: Modifier = Modifier,
    live: Boolean = false,
    margins: PaddingValues = PaddingValues(horizontal = ScreenGutter, vertical = 8.dp),
    extra: @Composable ColumnScope.() -> Unit = {},
    actions: @Composable FlowRowScope.() -> Unit = {},
) {
    Card(
        modifier = modifier.fillMaxWidth().padding(margins),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(Modifier.padding(start = 20.dp, end = 12.dp, top = 16.dp, bottom = 8.dp)) {
            Column(if (live) Modifier.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite } else Modifier) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.semantics { heading() }.padding(end = 8.dp),
                )
                if (body != null) {
                    Text(
                        text = body,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 4.dp, end = 8.dp),
                    )
                }
            }
            extra()
            FlowRow(
                modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
                horizontalArrangement = Arrangement.End,
                content = actions,
            )
        }
    }
}

/** An action of an [ActionCard]. */
@Composable
fun CardAction(label: String, onClick: () -> Unit) {
    TextButton(onClick = onClick, modifier = Modifier.heightIn(min = 48.dp)) { Text(label) }
}
