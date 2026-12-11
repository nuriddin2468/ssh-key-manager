package dev.sshkeymanager.android.history

import dev.sshkeymanager.android.core.PhoneDevice
import dev.sshkeymanager.android.core.SyncHistoryItem
import dev.sshkeymanager.android.core.SyncHistoryRecord
import dev.sshkeymanager.android.core.UndoChoices
import dev.sshkeymanager.android.core.UndoPreview
import dev.sshkeymanager.android.core.UndoResult

/** What the sync history asks of the core (`PhoneDevice`); tests stand in for it. */
interface HistoryBridge {
    /** The records, newest first. */
    fun list(): List<SyncHistoryItem>

    fun record(id: String): SyncHistoryRecord

    /** What undoing `id` would do; the core keeps it for [undo] while the vault is open. */
    fun preview(id: String): UndoPreview

    /** Drops the preview the core keeps. */
    fun close()

    fun undo(id: String, choices: UndoChoices): UndoResult
}

/** The core's `PhoneDevice`, made on first use; [close] needs it only once made. */
class RustHistory(
    private val device: () -> PhoneDevice,
    private val made: () -> PhoneDevice?,
) : HistoryBridge {
    override fun list() = device().syncHistory()

    override fun record(id: String) = device().syncHistoryRecord(id)

    override fun preview(id: String) = device().undoPreview(id)

    override fun close() {
        made()?.undoClose()
    }

    override fun undo(id: String, choices: UndoChoices) = device().undo(id, choices)
}
