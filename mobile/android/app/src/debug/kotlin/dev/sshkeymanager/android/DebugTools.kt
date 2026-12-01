package dev.sshkeymanager.android

import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Debug builds only (a release build has its own DebugTools, with nothing).
 * Until a computer can send the vault and its hosts (step E of
 * docs/mobile.md), the first screen offers made-up ones: the Rust core makes
 * them with the `test-vault` and `test-hosts` features, which only debug
 * builds turn on, and takes them the way it will take a computer's. Setting
 * the phone's master password and everything after it are the real thing.
 */
object DebugTools {
    fun testVault(graph: AppGraph, cache: File): (suspend () -> Unit)? =
        {
            withContext(Dispatchers.IO) {
                runCatching { graph.phoneVault.receiveTestVault(cache.path) }
                // Refused when the phone carries hosts already: they stay.
                runCatching { graph.hostStore.seedTestHosts() }
            }
            graph.session.load()
        }
}
