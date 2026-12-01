package dev.sshkeymanager.android.terminal

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.PersistableBundle
import dev.sshkeymanager.android.clipboard.SecretClipboard

/**
 * The system clipboard for terminals. Text copied from a terminal is marked
 * sensitive, as it may hold what a command printed (a token, a password):
 * the system then shows no preview of it. It isn't cleared after a while,
 * as a password from the vault is: the user may paste it anywhere later.
 */
class SystemTerminalClipboard(private val context: Context) : TerminalClipboard {
    private val manager get() = context.getSystemService(ClipboardManager::class.java)

    override fun copy(text: String) {
        val clip = ClipData.newPlainText(LABEL, text)
        clip.description.extras = PersistableBundle().apply { putBoolean(SecretClipboard.IS_SENSITIVE, true) }
        manager?.setPrimaryClip(clip)
    }

    override fun text(): String? =
        manager
            ?.primaryClip
            ?.takeIf { it.itemCount > 0 }
            ?.getItemAt(0)
            ?.coerceToText(context)
            ?.toString()

    private companion object {
        const val LABEL = "Terminal"
    }
}
