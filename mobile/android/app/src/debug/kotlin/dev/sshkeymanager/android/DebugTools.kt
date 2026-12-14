package dev.sshkeymanager.android

import android.content.Context
import dev.sshkeymanager.android.core.TestServerOptions
import dev.sshkeymanager.android.core.TestSshServer
import dev.sshkeymanager.android.devices.Discovery
import dev.sshkeymanager.android.devices.SampleDevices
import dev.sshkeymanager.android.devices.SyncBridge
import dev.sshkeymanager.android.history.HistoryBridge
import dev.sshkeymanager.android.history.SampleHistory
import dev.sshkeymanager.android.update.UpdateSource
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
 *
 * The update check can read a test server's manifest instead of GitHub's
 * ([updateSource]), and the sync history and My devices can be made-up
 * ([history], [devices]).
 */
object DebugTools {
    const val TEST_PORT: UShort = 2222u
    const val PASSWORD_PORT: UShort = 2223u
    const val TEST_PASSWORD = "test-password"
    const val TEST_CODE = "123456"

    private var servers: List<TestSshServer>? = null

    /**
     * Where the update check reads, if the file `debug-update-source` in the
     * app's files says so: the manifest's URL on its first line and the
     * prefix of its APKs' on the second, over HTTP or HTTPS, with no
     * redirects. Written with `adb shell run-as dev.sshkeymanager.android`,
     * for a server reached through `adb reverse` (mobile/android/README.md);
     * a release build reads only GitHub.
     */
    fun updateSource(context: Context): UpdateSource? {
        val lines = runCatching { File(context.filesDir, "debug-update-source").readLines() }.getOrNull() ?: return null
        val manifest = lines.getOrNull(0)?.trim().orEmpty()
        val prefix = lines.getOrNull(1)?.trim().orEmpty()
        if (manifest.isEmpty() || !prefix.endsWith("/")) return null
        return UpdateSource(manifestUrl = manifest, apkPrefix = prefix, redirectHosts = emptySet(), plainHttp = true)
    }

    /**
     * Made-up sync history, if the file `debug-history` in the app's files
     * says so (written with `adb shell run-as dev.sshkeymanager.android`):
     * records in every state, for looking at the history's screens without a
     * computer to sync with. Without the file, the real history.
     */
    fun history(context: Context): HistoryBridge? = if (File(context.filesDir, "debug-history").exists()) SampleHistory() else null

    /**
     * Made-up devices on My devices, if the file `debug-devices` in the
     * app's files says so: one in each state a row can show, for looking at
     * the screen without computers to sync with. The same object finds them
     * on the network; `autoOn` is the switch. Without the file, the real
     * ones.
     */
    fun devices(context: Context, autoOn: () -> Boolean): Pair<SyncBridge, Discovery>? =
        if (File(context.filesDir, "debug-devices").exists()) SampleDevices(autoOn).let { it to it } else null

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
