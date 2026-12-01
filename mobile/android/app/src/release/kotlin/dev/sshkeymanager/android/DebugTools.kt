package dev.sshkeymanager.android

import java.io.File

/**
 * The release build's half of DebugTools: no test vault and no test hosts.
 * Its Rust library is built without the `test-vault` and `test-hosts`
 * features, so the functions don't exist there either.
 */
object DebugTools {
    @Suppress("UNUSED_PARAMETER")
    fun testVault(graph: AppGraph, cache: File): (suspend () -> Unit)? = null
}
