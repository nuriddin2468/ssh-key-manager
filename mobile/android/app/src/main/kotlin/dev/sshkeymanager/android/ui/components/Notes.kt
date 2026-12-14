package dev.sshkeymanager.android.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.sshkeymanager.android.ui.theme.AppTheme

/**
 * What a [Note] says: done as asked, worth knowing, left for you to finish,
 * or gone wrong. The desktop's Callout tones.
 */
enum class NoteTone { Ok, Info, Warning, Critical }

/**
 * A note in a screen's flow, tinted by its [tone]: the phone's counterpart
 * of the desktop's Callout. The icon only repeats the tone; the text says
 * it. Under a `title` the text reads as its detail.
 */
@Composable
fun Note(tone: NoteTone, text: String?, modifier: Modifier = Modifier, title: String? = null) {
    val colors = MaterialTheme.colorScheme
    val notes = AppTheme.notes
    // Each tone has its own icon too, so tones don't differ by colour alone.
    val look =
        when (tone) {
            NoteTone.Ok -> Look(colors.primaryContainer, colors.onPrimaryContainer, colors.onPrimaryContainer, Icons.Filled.CheckCircle)
            // Tinted as the desktop's Callout, so they don't read as one of the screen's cards.
            NoteTone.Info -> Look(notes.info.container, colors.onSurface, notes.info.icon, Icons.Filled.Info, notes.info.border)
            NoteTone.Warning ->
                Look(notes.warning.container, colors.onSurface, notes.warning.icon, Icons.Filled.Warning, notes.warning.border)
            NoteTone.Critical -> Look(colors.errorContainer, colors.onErrorContainer, colors.onErrorContainer, CancelIcon)
        }
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = look.container,
        contentColor = look.content,
        border = look.border?.let { BorderStroke(1.dp, it) },
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.Top,
        ) {
            NoteIcon(look.symbol, look.icon)
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (title != null) {
                    Text(title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                }
                if (text != null) Text(text, style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

/** Material's filled Cancel icon, as the desktop's XCircle; the core icon set doesn't have it. */
private val CancelIcon: ImageVector =
    ImageVector.Builder(name = "Filled.Cancel", defaultWidth = 24.dp, defaultHeight = 24.dp, viewportWidth = 24f, viewportHeight = 24f)
        .addPath(
            pathData =
                addPathNodes(
                    "M12,2C6.47,2 2,6.47 2,12s4.47,10 10,10 10,-4.47 10,-10S17.53,2 12,2z" +
                        "M17,15.59L15.59,17 12,13.41 8.41,17 7,15.59 10.59,12 7,8.41 8.41,7 12,10.59 15.59,7 17,8.41 13.41,12 17,15.59z",
                ),
            fill = SolidColor(Color.Black),
        ).build()

/** Material's filled Inbox icon: changes that wait for the user. */
val InboxIcon: ImageVector =
    ImageVector.Builder(name = "Filled.Inbox", defaultWidth = 24.dp, defaultHeight = 24.dp, viewportWidth = 24f, viewportHeight = 24f)
        .addPath(
            pathData =
                addPathNodes(
                    "M19,3H4.99c-1.11,0 -1.98,0.89 -1.98,2L3,19c0,1.1 0.88,2 1.99,2H19c1.1,0 2,-0.9 2,-2V5C21,3.89 20.1,3 19,3z" +
                        "M19,15h-4c0,1.66 -1.35,3 -3,3s-3,-1.34 -3,-3H4.99V5H19V15z",
                ),
            fill = SolidColor(Color.Black),
        ).build()

/** Material's filled PauseCircle icon: something that waits for the user to act elsewhere. */
val PauseCircleIcon: ImageVector =
    ImageVector.Builder(name = "Filled.PauseCircle", defaultWidth = 24.dp, defaultHeight = 24.dp, viewportWidth = 24f, viewportHeight = 24f)
        .addPath(
            pathData =
                addPathNodes(
                    "M12,2C6.48,2 2,6.48 2,12s4.48,10 10,10 10,-4.48 10,-10S17.52,2 12,2z" +
                        "M11,16H9V8h2v8zM15,16h-2V8h2v8z",
                ),
            fill = SolidColor(Color.Black),
        ).build()

/** A tone's colours and icon. */
private class Look(val container: Color, val content: Color, val icon: Color, val symbol: ImageVector, val border: Color? = null)

@Composable
private fun NoteIcon(symbol: ImageVector, tint: Color) {
    Icon(symbol, contentDescription = null, tint = tint, modifier = Modifier.padding(top = 1.dp).size(18.dp))
}

/**
 * A short status beside a title, in words (never colour alone): "Undone",
 * "Partly undone"; `critical` for one that is wrong ("Can't be read").
 */
@Composable
fun StatusLabel(text: String, critical: Boolean = false) {
    val colors = MaterialTheme.colorScheme
    Surface(
        shape = RoundedCornerShape(percent = 50),
        color = if (critical) colors.errorContainer else colors.secondaryContainer,
        contentColor = if (critical) colors.onErrorContainer else colors.onSecondaryContainer,
    ) {
        Text(
            text,
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
        )
    }
}
