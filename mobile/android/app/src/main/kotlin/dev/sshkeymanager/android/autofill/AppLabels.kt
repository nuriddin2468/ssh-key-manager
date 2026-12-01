package dev.sshkeymanager.android.autofill

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build

/** The names installed apps show. An app chooses its own, so a question shows its package too. */
class AppLabels(context: Context) {
    private val packages = context.packageManager

    /** The name `packageName` shows, cleaned up by [shownLabel]; `null` if it isn't installed. */
    fun of(packageName: String): String? =
        try {
            val info =
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    packages.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0))
                } else {
                    packages.getApplicationInfo(packageName, 0)
                }
            shownLabel(packages.getApplicationLabel(info).toString())
        } catch (_: PackageManager.NameNotFoundException) {
            null
        }
}

/**
 * An app's name as a question shows it: one line, without control or
 * direction-changing characters (which could make a name read as
 * another), at most [MAX_LABEL] characters; `null` if nothing is left.
 */
fun shownLabel(label: String): String? {
    val line =
        label
            .map { if (Character.isISOControl(it)) ' ' else it }
            .filterNot { Character.getType(it) == Character.FORMAT.toInt() }
            .joinToString("")
            .split(Regex("\\s+"))
            .filter { it.isNotEmpty() }
            .joinToString(" ")
    if (line.isEmpty()) return null
    return if (line.length > MAX_LABEL) line.take(MAX_LABEL - 1).trimEnd() + "…" else line
}

private const val MAX_LABEL = 40
