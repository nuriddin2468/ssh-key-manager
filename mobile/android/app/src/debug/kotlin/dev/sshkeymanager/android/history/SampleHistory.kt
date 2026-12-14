package dev.sshkeymanager.android.history

import dev.sshkeymanager.android.core.CoreException
import dev.sshkeymanager.android.core.Counts
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.core.HistoryConflict
import dev.sshkeymanager.android.core.HistoryCounts
import dev.sshkeymanager.android.core.HistoryHost
import dev.sshkeymanager.android.core.HistoryKey
import dev.sshkeymanager.android.core.HistoryOp
import dev.sshkeymanager.android.core.HistorySettled
import dev.sshkeymanager.android.core.HistoryVaultItem
import dev.sshkeymanager.android.core.SyncHistoryItem
import dev.sshkeymanager.android.core.SyncHistoryRecord
import dev.sshkeymanager.android.core.ThereReport
import dev.sshkeymanager.android.core.UndoChoices
import dev.sshkeymanager.android.core.UndoHost
import dev.sshkeymanager.android.core.UndoHostConflict
import dev.sshkeymanager.android.core.UndoNotBack
import dev.sshkeymanager.android.core.UndoOp
import dev.sshkeymanager.android.core.UndoPreview
import dev.sshkeymanager.android.core.UndoResult
import dev.sshkeymanager.android.core.UndoReturn
import dev.sshkeymanager.android.core.UndoVaultConflict
import dev.sshkeymanager.android.core.UndoVaultItem
import dev.sshkeymanager.android.core.UndoVaultOff
import dev.sshkeymanager.android.core.VaultItemKind
import java.time.Duration
import java.time.Instant

/**
 * Debug builds only: a made-up sync history (DebugTools.history), with a
 * record in each state, a preview with every section and an Undo whose
 * result has every kind of note. Nothing in it is written anywhere.
 */
class SampleHistory : HistoryBridge {
    private val none = Counts(0u, 0u, 0u)

    private fun ago(hours: Long) = Instant.now().minus(Duration.ofHours(hours)).toString()

    private val counts =
        HistoryCounts(
            hosts = Counts(1u, 1u, 0u),
            keysAdded = 1u,
            logins = Counts(1u, 2u, 0u),
            environments = Counts(0u, 1u, 0u),
            shared = none,
            folders = Counts(1u, 0u, 0u),
            deferred = 0u,
            deferredThere = 0u,
            conflicts = 0u,
            devicesAdded = emptyList(),
            there = ThereReport(none, 0u, Counts(0u, 1u, 0u), none, none, none),
        )

    private var items =
        listOf(
            SyncHistoryItem("r1", ago(2), "MacBook Pro", true, false, false, null, null, true, counts),
            SyncHistoryItem(
                "r2",
                ago(30),
                "Office PC",
                false,
                // An automatic sync: "Automatic" in the list and the record.
                true,
                false,
                null,
                ago(26),
                true,
                counts.copy(hosts = none, keysAdded = 0u, environments = none, folders = none, there = null),
            ),
            SyncHistoryItem("r3", ago(75), "Office PC", false, false, false, ago(50), null, false, counts.copy(hosts = none, keysAdded = 0u)),
            SyncHistoryItem("r4", ago(120), "", false, false, true, null, null, false, null),
            SyncHistoryItem(
                "r5",
                ago(200),
                "MacBook Pro",
                true,
                false,
                false,
                null,
                null,
                false,
                HistoryCounts(none, 0u, none, none, none, none, 0u, 0u, 0u, emptyList(), null),
            ),
        )

    override fun list() = items

    override fun record(id: String): SyncHistoryRecord {
        val item = items.firstOrNull { it.id == id && !it.unreadable } ?: throw CoreException.Failed(ErrorCode.NOT_FOUND, id)
        if (item.counts?.logins?.changed == 0u) return SyncHistoryRecord(item, emptyList(), emptyList(), emptyList(), emptyList())
        return SyncHistoryRecord(
            item = item,
            hosts =
                listOf(
                    HistoryHost("web", HistoryOp.ADDED, emptyList()),
                    HistoryHost("db", HistoryOp.CHANGED, listOf("HostName", "User")),
                ),
            keys = listOf(HistoryKey("github.com", 22u, "ssh-ed25519", "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU")),
            items =
                listOf(
                    HistoryVaultItem("bank", VaultItemKind.LOGIN, HistoryOp.CHANGED, listOf("Password", "URL"), "Bank"),
                    HistoryVaultItem("mail", VaultItemKind.LOGIN, HistoryOp.ADDED, emptyList(), "Mail"),
                    HistoryVaultItem("notes", VaultItemKind.LOGIN, HistoryOp.BINNED, emptyList(), ""),
                    HistoryVaultItem("staging", VaultItemKind.ENVIRONMENT, HistoryOp.CHANGED, listOf("API_KEY"), "Staging"),
                    HistoryVaultItem("team", VaultItemKind.FOLDER, HistoryOp.ADDED, emptyList(), "Team"),
                ),
            conflicts =
                listOf(
                    HistoryConflict("shop", VaultItemKind.LOGIN, "Shop", false, false, listOf("Password"), HistorySettled.THEIRS),
                    HistoryConflict("api", null, "", false, false, listOf("HostName"), HistorySettled.MINE),
                ),
        )
    }

    override fun preview(id: String): UndoPreview {
        val item = items.firstOrNull { it.id == id } ?: throw CoreException.Failed(ErrorCode.NOT_FOUND, id)
        if (item.undone != null) throw CoreException.Failed(ErrorCode.ALREADY_EXISTS, id)
        if (id == "r2") {
            // A record whose copy no longer opens: only what the sync added goes.
            return UndoPreview(
                id, item.at, item.peerName,
                hosts = emptyList(),
                keys = emptyList(),
                vault = listOf(UndoVaultItem("mail", VaultItemKind.LOGIN, "Mail", UndoOp.DELETE, false, false)),
                hostConflicts = emptyList(),
                vaultConflicts = emptyList(),
                unavailable = listOf(HistoryVaultItem("bank", VaultItemKind.LOGIN, HistoryOp.CHANGED, listOf("Password"), "Bank")),
                vaultOff = UndoVaultOff.NO_COPY,
                returns = emptyList(),
                settled = false,
            )
        }
        return UndoPreview(
            id, item.at, item.peerName,
            hosts = listOf(UndoHost("web", UndoOp.DELETE), UndoHost("db", UndoOp.UPDATE)),
            keys = listOf(HistoryKey("github.com", 22u, "ssh-ed25519", "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU")),
            vault =
                listOf(
                    UndoVaultItem("bank", VaultItemKind.LOGIN, "Bank", UndoOp.UPDATE, false, false),
                    UndoVaultItem("mail", VaultItemKind.LOGIN, "Mail", UndoOp.DELETE, false, false),
                    UndoVaultItem("notes", VaultItemKind.LOGIN, "", UndoOp.UPDATE, false, true),
                    UndoVaultItem("team", VaultItemKind.FOLDER, "Team", UndoOp.DELETE, false, false),
                ),
            hostConflicts =
                listOf(UndoHostConflict("api", now = listOf("HostName 10.0.0.3", "User deploy"), before = listOf("HostName 10.0.0.2", "User deploy"))),
            vaultConflicts = listOf(UndoVaultConflict("shop", VaultItemKind.LOGIN, "Shop", false, false, listOf("Password"))),
            unavailable = listOf(HistoryVaultItem("staging", VaultItemKind.ENVIRONMENT, HistoryOp.CHANGED, listOf("API_KEY"), "Staging")),
            vaultOff = null,
            returns = listOf(UndoReturn("bank", projects = listOf("Shop"), lost = listOf("Legacy"))),
            settled = false,
        )
    }

    override fun close() = Unit

    override fun undo(id: String, choices: UndoChoices): UndoResult {
        val result =
            UndoResult(
                hosts = Counts(0u, 1u, 1u),
                keysRemoved = 1u,
                logins = Counts(0u, 1u, 1u),
                environments = none,
                shared = none,
                folders = Counts(0u, 0u, 1u),
                skipped = listOf("Shop").filter { "shop" !in choices.vault },
                failed = listOf(""),
                kept = 1u,
                notBack = listOf(UndoNotBack("Bank", "Legacy")),
                hostsLeft = false,
                keysLeft = true,
                vaultLeft = false,
                partly = true,
            )
        items = items.map { if (it.id == id) it.copy(undoneInPart = Instant.now().toString()) else it }
        return result
    }
}
