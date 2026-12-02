package dev.sshkeymanager.android.envs

import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import dev.sshkeymanager.android.FakeClipboard
import dev.sshkeymanager.android.FakeVault
import dev.sshkeymanager.android.MainDispatcherRule
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.SessionFixture
import dev.sshkeymanager.android.clipboard.Clipboard
import dev.sshkeymanager.android.core.EnvPart
import dev.sshkeymanager.android.core.EnvProject
import dev.sshkeymanager.android.core.EnvSection
import dev.sshkeymanager.android.core.EnvVariableInfo
import dev.sshkeymanager.android.core.Environment
import dev.sshkeymanager.android.core.EnvironmentDetail
import dev.sshkeymanager.android.core.LoginInput
import dev.sshkeymanager.android.core.ProjectColor
import dev.sshkeymanager.android.core.VaultStatus
import dev.sshkeymanager.android.ui.Notice
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

private val shop = EnvProject("p1", "Shop", ProjectColor.TEAL)

private fun environment(id: String, name: String, place: String = "Shop · api") =
    Environment(id = id, name = name, part = "api", place = place, variableCount = 3u, secretCount = 1u, modified = null)

private fun variable(
    name: String,
    secret: Boolean = false,
    empty: Boolean = false,
    sharedBy: UInt? = null,
    unresolved: Boolean = false,
) = EnvVariableInfo(name = name, secret = secret, note = "", empty = empty, sharedBy = sharedBy, unresolved = unresolved)

/** A vault with one environment, `staging`: a secret, a plain one, an empty one, a shared one and one whose shared value is gone. */
private fun FakeVault.withStaging() {
    envSections = listOf(EnvSection(shop, listOf(EnvPart("api", listOf(environment("e1", "staging"))))))
    envDetails["e1"] =
        EnvironmentDetail(
            environment = environment("e1", "staging"),
            project = shop,
            notes = "",
            variables =
                listOf(
                    variable("DATABASE_URL", secret = true),
                    variable("PORT"),
                    variable("FLAGS", empty = true),
                    variable("STRIPE_KEY", secret = true, sharedBy = 2u),
                    variable("SENTRY_DSN", secret = true, unresolved = true),
                ),
        )
    envValues["e1" to "DATABASE_URL"] = "postgres://db/shop"
    envValues["e1" to "PORT"] = "8080"
    envValues["e1" to "STRIPE_KEY"] = "sk-shared"
}

class EnvironmentsViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private val fixture = SessionFixture(main.dispatcher, CoroutineScope(SupervisorJob()), VaultStatus.UNLOCKED)

    @Test
    fun `the list is the core's sections, as computers group them`() {
        fixture.vault.withStaging()
        val model = EnvironmentsViewModel(fixture.session)
        assertEquals(EnvironmentsState(loading = false, sections = fixture.vault.envSections), model.uiState.value)
        // No value is read for the list.
        assertEquals(0, fixture.vault.envValueCalls)
    }

    @Test
    fun `a vault without environments shows an empty list`() {
        val model = EnvironmentsViewModel(fixture.session)
        assertEquals(EnvironmentsState(loading = false), model.uiState.value)
    }

    @Test
    fun `a list that can't be read says so`() {
        fixture.vault.lock()
        val model = EnvironmentsViewModel(fixture.session)
        assertFalse(model.uiState.value.loading)
        assertEquals(R.string.error_other, model.uiState.value.error)
    }
}

@OptIn(ExperimentalCoroutinesApi::class)
class EnvironmentViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private val fixture = SessionFixture(main.dispatcher, CoroutineScope(SupervisorJob()), VaultStatus.UNLOCKED)
    private var now = 0L

    init {
        fixture.vault.withStaging()
    }

    private fun model() = EnvironmentViewModel("e1", fixture.session, fixture.clipboard, { now })

    @Test
    fun `variables come without values until one is shown`() {
        val model = model()
        assertEquals("staging", model.uiState.value.detail?.environment?.name)
        assertNull(model.uiState.value.shown)
        assertEquals(0, fixture.vault.envValueCalls)
        model.toggle("DATABASE_URL")
        assertEquals(ShownValue("DATABASE_URL", "postgres://db/shop"), model.uiState.value.shown)
        model.toggle("DATABASE_URL")
        assertNull(model.uiState.value.shown)
    }

    @Test
    fun `one value at a time, showing another hides the first`() {
        val model = model()
        model.toggle("DATABASE_URL")
        model.toggle("PORT")
        assertEquals(ShownValue("PORT", "8080"), model.uiState.value.shown)
        // A shared one's value is resolved by the core.
        model.toggle("STRIPE_KEY")
        assertEquals(ShownValue("STRIPE_KEY", "sk-shared"), model.uiState.value.shown)
    }

    @Test
    fun `an empty value or one whose shared value is gone isn't asked for`() {
        val model = model()
        model.toggle("PORT")
        model.toggle("FLAGS")
        model.toggle("SENTRY_DSN")
        model.copy("FLAGS")
        model.copy("SENTRY_DSN")
        assertNull(model.uiState.value.shown)
        assertEquals(1, fixture.vault.envValueCalls)
        assertTrue(fixture.clipboard.clips.isEmpty())
    }

    @Test
    fun `a shown value hides itself after a while, sleep included`() {
        val model = model()
        model.toggle("DATABASE_URL")
        now += EnvironmentViewModel.SHOWN_MILLIS - 1
        model.refresh()
        assertEquals("postgres://db/shop", model.uiState.value.shown?.value)
        now += 1
        model.refresh()
        assertNull(model.uiState.value.shown)
    }

    @Test
    fun `a hide wins over a show still on its way`() =
        runTest {
            val slow = StandardTestDispatcher(testScheduler)
            val fixture = SessionFixture(slow, backgroundScope, VaultStatus.UNLOCKED)
            fixture.vault.withStaging()
            val model = EnvironmentViewModel("e1", fixture.session, fixture.clipboard, { now })
            advanceUntilIdle()
            model.toggle("DATABASE_URL")
            // Tapped again before the core answered.
            model.toggle("DATABASE_URL")
            advanceUntilIdle()
            assertNull(model.uiState.value.shown)
        }

    @Test
    fun `a secret's copy is cleared after a while, a plain value's isn't, as on computers`() =
        runTest(main.dispatcher) {
            val model = model()
            model.copy("DATABASE_URL")
            assertEquals(FakeClipboard.Clip("DATABASE_URL", "postgres://db/shop", clear = true), fixture.clipboard.clips.last())
            assertEquals(Notice.Copied("DATABASE_URL", Clipboard.CLEAR_SECONDS), model.notice.first())
            model.copy("PORT")
            assertEquals(FakeClipboard.Clip("PORT", "8080", clear = false), fixture.clipboard.clips.last())
            assertEquals(Notice.Copied("PORT", null), model.notice.first())
            // Copying shows nothing.
            assertNull(model.uiState.value.shown)
        }

    @Test
    fun `a changed environment hides the shown value`() {
        val model = model()
        model.toggle("DATABASE_URL")
        val detail = fixture.vault.envDetails.getValue("e1")
        fixture.vault.envDetails["e1"] = detail.copy(notes = "Changed on a computer.")
        // Any change saved in the vault reloads the environment.
        kotlinx.coroutines.runBlocking { fixture.session.change { addLogin(LoginInput(title = "New")) } }
        assertEquals("Changed on a computer.", model.uiState.value.detail?.notes)
        assertNull(model.uiState.value.shown)
    }

    @Test
    fun `an environment that went away says so`() {
        fixture.vault.envDetails.clear()
        val model = model()
        assertTrue(model.uiState.value.gone)
        assertNull(model.uiState.value.detail)
    }

    @Test
    fun `leaving the screen drops what it showed`() {
        val store = ViewModelStore()
        val model = ViewModelProvider.create(store, viewModelFactory { initializer { model() } })[EnvironmentViewModel::class.java]
        model.toggle("DATABASE_URL")
        store.clear()
        assertEquals(EnvironmentState(), model.uiState.value)
    }

    @Test
    fun `the state's text never holds a value`() {
        val model = model()
        model.toggle("DATABASE_URL")
        assertFalse(model.uiState.value.toString().contains("postgres"))
    }

    @Test
    fun `a value that can't be read is told once, not shown`() =
        runTest(main.dispatcher) {
            val model = model()
            fixture.vault.lock()
            launch { model.toggle("DATABASE_URL") }
            assertEquals(Notice.Text(R.string.error_other), model.notice.first())
            assertNull(model.uiState.value.shown)
        }
}
