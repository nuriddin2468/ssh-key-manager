package dev.sshkeymanager.android

import dev.sshkeymanager.android.core.TestServerOptions
import dev.sshkeymanager.android.core.TestSshServer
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
 *
 * The made-up hosts include two on this phone, where the debug build's own
 * SSH servers (`test-server` feature) listen once the servers list has been
 * opened, each with a shell that echoes: `test-server` ([TEST_PORT]) takes
 * any key the phone proves it holds, or the password `test-password`;
 * `test-password` ([PASSWORD_PORT]) takes no key, asks for the password
 * `test-password` and then the one-time code [TEST_CODE].
 */
object DebugTools {
    const val TEST_PORT: UShort = 2222u
    const val PASSWORD_PORT: UShort = 2223u
    const val TEST_PASSWORD = "test-password"
    const val TEST_CODE = "123456"

    private var servers: List<TestSshServer>? = null

    fun testVault(graph: AppGraph, cache: File): (suspend () -> Unit)? =
        {
            withContext(Dispatchers.IO) {
                runCatching { graph.phoneVault.receiveTestVault(cache.path) }
                // Refused when the phone carries hosts already: they stay.
                runCatching {
                    graph.hostStore.seedTestHosts()
                    graph.hostStore.seedTestServer("test-server", TEST_PORT)
                    graph.hostStore.seedTestServer("test-password", PASSWORD_PORT)
                }
            }
            graph.session.load()
        }

    /** The servers list opened: starts the test servers, once per process. */
    suspend fun onServers() =
        withContext(Dispatchers.IO) {
            synchronized(this@DebugTools) {
                if (servers == null) {
                    servers =
                        listOf(
                            TestServerOptions(hostKeySeed = 2u, password = TEST_PASSWORD, anyKey = true, port = TEST_PORT),
                            TestServerOptions(hostKeySeed = 3u, password = TEST_PASSWORD, code = TEST_CODE, port = PASSWORD_PORT),
                        ).mapNotNull { runCatching { TestSshServer.start(it) }.getOrNull() }
                }
            }
        }
}
