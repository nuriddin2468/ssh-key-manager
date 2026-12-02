package dev.sshkeymanager.android

import java.io.File

/**
 * The release build's half of DebugTools: no test vault, no test hosts and
 * no test server. Its Rust library is built without the `test-vault`,
 * `test-hosts` and `test-server` features, so the functions don't exist
 * there either.
 */
object DebugTools {
    @Suppress("UNUSED_PARAMETER")
    fun testVault(graph: AppGraph, cache: File): (suspend () -> Unit)? = null

    suspend fun onServers() = Unit
}
