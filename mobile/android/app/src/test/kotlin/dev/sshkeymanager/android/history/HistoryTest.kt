package dev.sshkeymanager.android.history

import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import dev.sshkeymanager.android.MainDispatcherRule
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.Counts
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.core.SyncHistoryItem
import dev.sshkeymanager.android.core.SyncHistoryRecord
import dev.sshkeymanager.android.core.UndoChoices
import dev.sshkeymanager.android.core.UndoHostConflict
import dev.sshkeymanager.android.core.UndoOp
import dev.sshkeymanager.android.core.UndoPreview
import dev.sshkeymanager.android.core.UndoResult
import dev.sshkeymanager.android.core.UndoVaultConflict
import dev.sshkeymanager.android.core.UndoVaultItem
import dev.sshkeymanager.android.core.VaultItemKind
import dev.sshkeymanager.android.failed
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.asCoroutineDispatcher
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class HistoryTest {
    @get:Rule val main = MainDispatcherRule()

    private val none = Counts(0u, 0u, 0u)
    private val item =
        SyncHistoryItem(
            id = "r1",
            at = "2026-12-11T09:30:00Z",
            peerName = "Laptop",
            initiator = true,
            unreadable = false,
            undone = null,
            undoneInPart = null,
            undoable = true,
            counts = null,
        )
    private val preview =
        UndoPreview(
            id = "r1",
            at = item.at,
            peerName = "Laptop",
            hosts = emptyList(),
            keys = emptyList(),
            vault = listOf(UndoVaultItem("bank", VaultItemKind.LOGIN, "Bank", UndoOp.UPDATE, removal = false, fromBin = false)),
            hostConflicts = listOf(UndoHostConflict("web", now = listOf("HostName 10.0.0.3"), before = listOf("HostName 10.0.0.2"))),
            vaultConflicts = listOf(UndoVaultConflict("mail", VaultItemKind.LOGIN, "Mail", deletedNow = false, deletedBefore = false, fields = listOf("Password"))),
            unavailable = emptyList(),
            vaultOff = null,
            returns = emptyList(),
            settled = false,
        )
    private val result =
        UndoResult(
            hosts = none,
            keysRemoved = 0u,
            logins = Counts(0u, 1u, 0u),
            environments = none,
            shared = none,
            folders = none,
            skipped = emptyList(),
            failed = emptyList(),
            kept = 0u,
            notBack = emptyList(),
            hostsLeft = false,
            keysLeft = false,
            vaultLeft = false,
            partly = false,
        )

    private class FakeHistory(var items: List<SyncHistoryItem>, var preview: UndoPreview, var result: UndoResult) : HistoryBridge {
        var failList: Throwable? = null
        var failPreview: Throwable? = null
        var failUndo: Throwable? = null
        val undone = mutableListOf<Pair<String, UndoChoices>>()
        var previews = 0
        var closed = 0

        override fun list(): List<SyncHistoryItem> = failList?.let { throw it } ?: items

        override fun record(id: String): SyncHistoryRecord {
            val item = items.firstOrNull { it.id == id } ?: throw failed(ErrorCode.NOT_FOUND)
            return SyncHistoryRecord(item, emptyList(), emptyList(), emptyList(), emptyList())
        }

        override fun preview(id: String): UndoPreview {
            previews++
            failPreview?.let { throw it }
            return preview
        }

        override fun close() {
            closed++
        }

        override fun undo(id: String, choices: UndoChoices): UndoResult {
            failUndo?.let { throw it }
            undone += id to choices
            return result
        }
    }

    private val history = FakeHistory(listOf(item), preview, result)

    @Test
    fun the_list_loads_and_says_why_when_it_cant() {
        val model = SyncHistoryViewModel(history, main.dispatcher)
        assertTrue(model.state.value.loading)
        model.load()
        assertEquals(listOf(item), model.state.value.items)
        history.failList = failed(ErrorCode.IO)
        model.load()
        assertEquals(R.string.error_storage, model.state.value.error)
    }

    @Test
    fun a_record_opens_and_one_gone_says_so() {
        val model = SyncRecordViewModel("r1", history, main.dispatcher)
        model.load()
        assertEquals(item, model.state.value.record?.item)
        val gone = SyncRecordViewModel("r9", history, main.dispatcher)
        gone.load()
        assertNull(gone.state.value.record)
        assertEquals(R.string.error_other, gone.state.value.error)
    }

    @Test
    fun what_is_not_chosen_is_kept_and_the_choices_go_to_the_undo() {
        var changed = 0
        val model = UndoViewModel("r1", history, main.dispatcher, onChanged = { changed++ })
        val shown = model.state.value as UndoViewModel.State.Preview
        assertTrue(shown.hosts.isEmpty() && shown.vault.isEmpty())
        model.chooseHost("web", putBack = true)
        model.chooseItem("mail", putBack = true)
        model.chooseItem("mail", putBack = false)
        model.undo()
        assertEquals(listOf("r1" to UndoChoices(hosts = listOf("web"), vault = emptyList())), history.undone)
        assertEquals(UndoViewModel.State.Done(result, "Laptop"), model.state.value)
        assertEquals(1, changed)
    }

    @Test
    fun a_stale_preview_asks_to_look_again_and_looks() {
        history.failUndo = failed(ErrorCode.CONFLICT)
        var changed = 0
        val model = UndoViewModel("r1", history, main.dispatcher, onChanged = { changed++ })
        model.undo()
        val shown = model.state.value as UndoViewModel.State.Preview
        assertTrue(shown.stale)
        assertEquals(R.string.undo_stale, shown.error)
        assertFalse(shown.undoing)
        assertEquals(0, changed)
        model.load()
        assertEquals(2, history.previews)
        assertFalse((model.state.value as UndoViewModel.State.Preview).stale)
    }

    @Test
    fun busy_and_undone_already_are_said_in_their_own_words() {
        history.failPreview = failed(ErrorCode.BUSY)
        val busy = UndoViewModel("r1", history, main.dispatcher)
        assertEquals(UndoViewModel.State.Failed(R.string.history_busy), busy.state.value)
        history.failPreview = failed(ErrorCode.ALREADY_EXISTS)
        val undone = UndoViewModel("r1", history, main.dispatcher)
        // Looking again can't help there.
        assertEquals(UndoViewModel.State.Failed(R.string.history_undone_already, retry = false), undone.state.value)
        // Busy while undoing: the preview stays, and Undo can be pressed again.
        history.failPreview = null
        history.failUndo = failed(ErrorCode.BUSY)
        val model = UndoViewModel("r1", history, main.dispatcher)
        model.undo()
        val shown = model.state.value as UndoViewModel.State.Preview
        assertEquals(R.string.history_busy, shown.error)
        assertFalse(shown.stale)
    }

    @Test
    fun an_undo_that_used_the_preview_up_asks_to_look_again() {
        // Failed in the core: the preview it kept is gone.
        history.failUndo = failed(ErrorCode.IO)
        val model = UndoViewModel("r1", history, main.dispatcher)
        model.undo()
        val shown = model.state.value as UndoViewModel.State.Preview
        assertTrue(shown.stale)
        assertEquals(R.string.error_storage, shown.error)
        // Undone meanwhile (another way in): nothing to look at again.
        history.failUndo = failed(ErrorCode.ALREADY_EXISTS)
        model.load()
        model.undo()
        assertEquals(UndoViewModel.State.Failed(R.string.history_undone_already, retry = false), model.state.value)
    }

    @Test
    fun an_undo_finishes_and_the_vault_is_read_again_if_the_screen_goes_meanwhile() {
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val changed = CountDownLatch(1)
        val slow =
            object : HistoryBridge by history {
                override fun undo(id: String, choices: UndoChoices): UndoResult {
                    started.countDown()
                    release.await(5, TimeUnit.SECONDS)
                    return history.undo(id, choices)
                }
            }
        val io = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
        try {
            val store = ViewModelStore()
            val factory = viewModelFactory { initializer { UndoViewModel("r1", slow, io, onChanged = { changed.countDown() }) } }
            val model = ViewModelProvider.create(store, factory)[UndoViewModel::class]
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (model.state.value !is UndoViewModel.State.Preview && System.nanoTime() < deadline) Thread.sleep(10)
            model.undo()
            assertTrue(started.await(5, TimeUnit.SECONDS))
            // The screen goes while the core writes.
            store.clear()
            release.countDown()
            assertTrue("the vault wasn't read again", changed.await(5, TimeUnit.SECONDS))
            assertEquals(1, history.undone.size)
            assertEquals(1, history.closed)
        } finally {
            io.close()
        }
    }

    @Test
    fun the_preview_the_core_keeps_goes_with_the_screen() {
        val store = ViewModelStore()
        val factory = viewModelFactory { initializer { UndoViewModel("r1", history, main.dispatcher) } }
        ViewModelProvider.create(store, factory)[UndoViewModel::class]
        assertEquals(0, history.closed)
        store.clear()
        assertEquals(1, history.closed)
    }

    @Test
    fun entries_go_to_the_bin_and_folders_are_deleted() {
        fun change(op: UndoOp, kind: VaultItemKind = VaultItemKind.LOGIN, removal: Boolean = false, fromBin: Boolean = false) =
            UndoVaultItem("x", kind, "X", op, removal, fromBin)
        assertEquals(R.string.undo_does_add, vaultDoes(change(UndoOp.ADD)))
        assertEquals(R.string.undo_does_bin, vaultDoes(change(UndoOp.DELETE)))
        assertEquals(R.string.undo_does_delete, vaultDoes(change(UndoOp.DELETE, VaultItemKind.FOLDER)))
        assertEquals(R.string.undo_does_bin, vaultDoes(change(UndoOp.UPDATE, removal = true)))
        assertEquals(R.string.undo_does_from_bin, vaultDoes(change(UndoOp.UPDATE, fromBin = true)))
        assertEquals(R.string.undo_does_update, vaultDoes(change(UndoOp.UPDATE)))
        assertEquals("SHA256:1AknmnB355dv…", shortFingerprint("SHA256:1AknmnB355dvpFBt6YxCSatzX+YzRyCwMqx8rl1TWUw"))
    }
}
