package dev.sshkeymanager.android

import android.content.Context
import dev.sshkeymanager.android.devices.Discovery
import dev.sshkeymanager.android.devices.SyncBridge
import dev.sshkeymanager.android.history.HistoryBridge
import dev.sshkeymanager.android.update.UpdateSource
import java.io.File

/**
 * The release build's half of DebugTools: no test vault, no test hosts, no
 * test server, no sample sync history or devices, and the update check reads GitHub
 * alone. Its Rust library is
 * built without the `test-vault`, `test-hosts` and `test-server` features,
 * so the functions don't exist there either.
 */
object DebugTools {
    @Suppress("UNUSED_PARAMETER")
    fun testVault(graph: AppGraph, cache: File): (suspend () -> Unit)? = null

    suspend fun onServers() = Unit

    @Suppress("UNUSED_PARAMETER")
    fun updateSource(context: Context): UpdateSource? = null

    @Suppress("UNUSED_PARAMETER")
    fun history(context: Context): HistoryBridge? = null

    @Suppress("UNUSED_PARAMETER")
    fun devices(context: Context, autoOn: () -> Boolean): Pair<SyncBridge, Discovery>? = null
}
