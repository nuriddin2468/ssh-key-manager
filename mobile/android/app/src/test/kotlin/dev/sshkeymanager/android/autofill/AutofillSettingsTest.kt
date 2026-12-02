package dev.sshkeymanager.android.autofill

import dev.sshkeymanager.android.MainDispatcherRule
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.SessionFixture
import dev.sshkeymanager.android.core.AllowedApp
import dev.sshkeymanager.android.core.VaultStatus
import dev.sshkeymanager.android.ui.Notice
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class AutofillSettingsTest {
    @get:Rule val main = MainDispatcherRule()

    private val fixture = SessionFixture(main.dispatcher, CoroutineScope(SupervisorJob()), VaultStatus.UNLOCKED)
    private val autofill = FakeAutofill()
    private val status =
        object : AutofillStatus {
            var on = false
            override val supported = true

            override fun isOn() = on

            override fun turnOff() {
                on = false
            }
        }

    private fun model() = AutofillSettingsViewModel(fixture.session, autofill, status, labelOf = { if (it == FakeAutofill.BANK) "Bank" else null })

    @Test
    fun `shows whether autofill is on, read again on refresh`() {
        val model = model()
        assertFalse(model.uiState.value.on)
        status.on = true
        model.refresh()
        assertTrue(model.uiState.value.on)
        model.turnOff()
        assertFalse(model.uiState.value.on)
    }

    @Test
    fun `lists the allowed apps and forgets one`() =
        runTest(main.dispatcher) {
            autofill.allowed += AllowedApp(FakeAutofill.BANK, listOf("Bank", "Bank, joint"), 1u)
            autofill.allowed += AllowedApp("com.example.gone", emptyList(), 2u)
            val model = model()
            model.refresh()
            val apps = model.uiState.value.apps!!
            assertEquals(AllowedAppRow(FakeAutofill.BANK, "Bank", listOf("Bank", "Bank, joint")), apps[0])
            assertNull(apps[1].label)

            model.forget(apps[0])
            assertEquals(Notice.Text(R.string.autofill_forgotten, "Bank"), model.notice.first())
            assertEquals(listOf("com.example.gone"), model.uiState.value.apps!!.map { it.packageName })
        }

    @Test
    fun `a list that can't be read shows so, and resetting starts it over`() =
        runTest(main.dispatcher) {
            autofill.allowed += AllowedApp(FakeAutofill.BANK, listOf("Bank"), 1u)
            autofill.unreadable = true
            val model = model()
            model.refresh()
            assertTrue(model.uiState.value.appsUnreadable)
            assertNull(model.uiState.value.apps)

            model.resetApps()
            assertEquals(Notice.Text(R.string.autofill_apps_reset_done), model.notice.first())
            assertEquals(1, autofill.resets)
            assertFalse(model.uiState.value.appsUnreadable)
            assertEquals(emptyList<AllowedAppRow>(), model.uiState.value.apps)
        }

    @Test
    fun `tickets open a suggestion silently once`() {
        val ticket = LaunchTickets.issue()
        assertTrue(LaunchTickets.take(ticket))
        assertFalse(LaunchTickets.take(ticket))
        assertFalse(LaunchTickets.take("not issued"))
        assertFalse(LaunchTickets.take(null))
        assertTrue(LaunchTickets.issue() != LaunchTickets.issue())
    }

    @Test
    fun `app names lose what could disguise them`() {
        assertEquals("My Bank", shownLabel("  My\nBank  "))
        // A right-to-left override would show "knaB" as "Bank".
        assertEquals("knaB", shownLabel("‮knaB"))
        assertNull(shownLabel(" ​ "))
        assertEquals(40, shownLabel("a".repeat(100))!!.length)
    }

    /** The manifest's `<queries>` lets the service see the browsers the core trusts: the same list. */
    @Test
    fun `the manifest names every browser on the core's allowlist`() {
        val app = generateSequence(File("").absoluteFile) { it.parentFile }.first { File(it, "src/main/AndroidManifest.xml").exists() }
        val manifest = File(app, "src/main/AndroidManifest.xml").readText()
        val allowlist = File(app, "../../../crates/sshkm-mobile/src/vault/autofill/browsers.rs").readText()
        val queried = Regex("""<package android:name="([^"]+)"""").findAll(manifest).map { it.groupValues[1] }.toSet()
        val trusted = Regex("""browser\(\s*"[^"]+",\s*"([^"]+)"""").findAll(allowlist).map { it.groupValues[1] }.toSet()
        assertTrue(trusted.size > 20)
        assertEquals(trusted, queried)
    }
}
