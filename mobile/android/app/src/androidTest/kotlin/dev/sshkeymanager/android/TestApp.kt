package dev.sshkeymanager.android

import androidx.test.platform.app.InstrumentationRegistry
import org.junit.rules.ExternalResource

/**
 * Starts each test from a phone without a vault or hosts: the app's vault and
 * hosts folders and preferences are wiped and a new [AppGraph] made, before
 * the activity starts.
 */
class FreshApp : ExternalResource() {
    val app: SshkmApplication
        get() = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext as SshkmApplication

    override fun before() {
        AppGraph.vaultFolder(app).deleteRecursively()
        AppGraph.hostsFolder(app).deleteRecursively()
        java.io.File(app.noBackupFilesDir, "hosts.damaged").deleteRecursively()
        for (name in listOf("vault", "clipboard", "terminal")) {
            app.getSharedPreferences(name, 0).edit().clear().commit()
        }
        // Sessions of an earlier test end with its graph.
        InstrumentationRegistry.getInstrumentation().runOnMainSync { runCatching { app.graph.terminals.closeAll() } }
        app.graph = AppGraph(app)
    }
}
