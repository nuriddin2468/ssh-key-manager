package dev.sshkeymanager.android.autofill

import dev.sshkeymanager.android.FakeVault
import dev.sshkeymanager.android.MainDispatcherRule
import dev.sshkeymanager.android.SessionFixture
import dev.sshkeymanager.android.core.AllowedApp
import dev.sshkeymanager.android.core.AppTrust
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.core.FillCheck
import dev.sshkeymanager.android.core.FillMatches
import dev.sshkeymanager.android.core.FillOffer
import dev.sshkeymanager.android.core.FillRefusal
import dev.sshkeymanager.android.core.FillRequester
import dev.sshkeymanager.android.core.FillTarget
import dev.sshkeymanager.android.core.FillValues
import dev.sshkeymanager.android.core.VaultStatus
import dev.sshkeymanager.android.failed
import dev.sshkeymanager.android.vault.VaultState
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

/** The core's autofill, in memory. */
class FakeAutofill : AutofillBridge {
    var target: FillTarget = FillTarget.App(BANK, AppTrust.NEW)
    var offers = listOf<FillOffer>()
    val checks = mutableMapOf<String, FillCheck>()
    val fills = mutableListOf<String>()
    val requesters = mutableListOf<FillRequester>()
    val allowed = mutableListOf<AllowedApp>()
    var lockedNext = false
    var unreadable = false
    var resets = 0

    override fun matches(requester: FillRequester): FillMatches {
        if (lockedNext) throw failed(ErrorCode.VAULT_LOCKED)
        if (unreadable && target is FillTarget.App) throw failed(ErrorCode.PARSE)
        requesters += requester
        return FillMatches(target, offers)
    }

    override fun check(requester: FillRequester, id: String) = checks[id] ?: throw failed(ErrorCode.NOT_FOUND)

    override fun fill(requester: FillRequester, id: String, confirmed: Boolean, withPassword: Boolean): FillValues {
        if (checks[id] != FillCheck.Allowed && !confirmed) throw failed(ErrorCode.INVALID_INPUT)
        fills += "$id confirmed=$confirmed password=$withPassword"
        return FillValues("user-$id", if (withPassword) "secret-$id" else null)
    }

    override fun apps(): List<AllowedApp> = if (unreadable) throw failed(ErrorCode.PARSE) else allowed.toList()

    override fun forgetApp(packageName: String) {
        if (unreadable) throw failed(ErrorCode.PARSE)
        allowed.removeAll { it.packageName == packageName }
    }

    override fun resetApps() {
        resets++
        unreadable = false
        allowed.clear()
    }

    companion object {
        const val BANK = "com.example.bank"

        fun offer(id: String, title: String) = FillOffer(id, title, "user-$id", exact = true, allowed = false)
    }
}

class FillViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private val fixture = SessionFixture(main.dispatcher, CoroutineScope(SupervisorJob()), VaultStatus.UNLOCKED)
    private val autofill = FakeAutofill()
    private var requesterReads = 0

    init {
        for ((id, title) in listOf("1" to "Bank", "2" to "Bank, joint", "3" to "GitHub", "4" to "Mail")) {
            fixture.vault.put(FakeVault.login(id, title, "user-$id", if (id == "3") "https://github.com" else ""), password = "secret-$id")
        }
    }

    private fun model(mode: FillLaunch.Mode, loginId: String? = null, withPassword: Boolean = true, fresh: Boolean = true) =
        FillViewModel(
            session = fixture.session,
            autofill = autofill,
            mode = mode,
            loginId = loginId,
            withPassword = withPassword,
            fresh = fresh,
            requesterOf = {
                requesterReads++
                FillRequester(FakeAutofill.BANK, listOf("aa".repeat(32)), emptyList(), null, null)
            },
            labelOf = { if (it == FakeAutofill.BANK) "Bank" else null },
        )

    @Test
    fun `a login the app was allowed fills at once, with the certificates read now`() =
        runTest(main.dispatcher) {
            autofill.checks["1"] = FillCheck.Allowed
            val model = model(FillLaunch.Mode.LOGIN, "1")
            model.start()
            val filled = model.filled.first()
            assertEquals("user-1", filled.username)
            assertEquals("secret-1", filled.password)
            assertEquals(listOf("1 confirmed=false password=true"), autofill.fills)
            // Read again at each step: the matches, the check, the fill.
            assertEquals(3, requesterReads)
        }

    @Test
    fun `a suggestion opened again asks even for a login that fills without asking`() =
        runTest(main.dispatcher) {
            autofill.checks["1"] = FillCheck.Allowed
            val model = model(FillLaunch.Mode.LOGIN, "1", fresh = false)
            model.start()
            val confirm = model.step.value as FillStep.Confirm
            assertEquals(Ask.Again, confirm.ask)
            assertTrue(autofill.fills.isEmpty())
            model.confirm()
            assertEquals("secret-1", model.filled.first().password)
        }

    @Test
    fun `a list of allowed apps that can't be read says so`() =
        runTest(main.dispatcher) {
            autofill.unreadable = true
            val model = model(FillLaunch.Mode.SEARCH)
            model.start()
            assertEquals(FillStep.Failed(dev.sshkeymanager.android.R.string.autofill_apps_damaged), model.step.value)
        }

    @Test
    fun `an https login picked for an http page is refused`() =
        runTest(main.dispatcher) {
            autofill.target = FillTarget.Page("Chrome", "http://github.com", "github.com")
            autofill.checks["3"] = FillCheck.Refused(FillRefusal.INSECURE_PAGE)
            val model = model(FillLaunch.Mode.SEARCH)
            model.start()
            model.pick("3")
            assertEquals(FillStep.Refused(Where.Page("github.com"), FillRefusal.INSECURE_PAGE), model.step.value)
            assertTrue(autofill.fills.isEmpty())
        }

    @Test
    fun `the first fill into an app asks, and fills on yes`() =
        runTest(main.dispatcher) {
            autofill.checks["1"] = FillCheck.AskApp
            val model = model(FillLaunch.Mode.LOGIN, "1", withPassword = false)
            model.start()
            val confirm = model.step.value as FillStep.Confirm
            assertEquals(Where.App("Bank", FakeAutofill.BANK), confirm.where)
            assertEquals("Bank", confirm.title)
            assertEquals(Ask.App, confirm.ask)
            assertNull(confirm.back)
            assertTrue(autofill.fills.isEmpty())
            model.confirm()
            val filled = model.filled.first()
            assertNull(filled.password)
            assertEquals(listOf("1 confirmed=true password=false"), autofill.fills)
        }

    @Test
    fun `after unlocking, the one login that fits is used, several are offered`() =
        runTest(main.dispatcher) {
            autofill.offers = listOf(FakeAutofill.offer("1", "Bank"))
            autofill.checks["1"] = FillCheck.Allowed
            val one = model(FillLaunch.Mode.UNLOCK)
            one.start()
            assertEquals("user-1", one.filled.first().username)

            autofill.offers = listOf(FakeAutofill.offer("1", "Bank"), FakeAutofill.offer("2", "Bank, joint"))
            val several = model(FillLaunch.Mode.UNLOCK)
            several.start()
            val pick = several.step.value as FillStep.Pick
            assertEquals(listOf("1", "2"), pick.shownSuggested.map { it.id })
            // The rest of the vault, without repeating those.
            assertEquals(listOf("3", "4"), pick.shown.map { it.id })
        }

    @Test
    fun `search finds any login, and another site's login asks every time`() =
        runTest(main.dispatcher) {
            autofill.target = FillTarget.Page("Chrome", "https://example.com", "example.com")
            autofill.checks["3"] = FillCheck.AskSite("github.com")
            val model = model(FillLaunch.Mode.SEARCH)
            model.start()
            model.search("git")
            val pick = model.step.value as FillStep.Pick
            assertEquals(Where.Page("example.com"), pick.where)
            assertEquals(listOf("3"), pick.shown.map { it.id })
            assertTrue(pick.shownSuggested.isEmpty())

            model.pick("3")
            val confirm = model.step.value as FillStep.Confirm
            assertEquals(Ask.Site("github.com"), confirm.ask)
            // No: back to the list, as it was.
            assertTrue(model.decline())
            assertEquals(pick, model.step.value)
            assertTrue(autofill.fills.isEmpty())

            model.pick("3")
            model.confirm()
            assertEquals("user-3", model.filled.first().username)
        }

    @Test
    fun `a no without a list ends the fill`() =
        runTest(main.dispatcher) {
            autofill.checks["1"] = FillCheck.AskApp
            val model = model(FillLaunch.Mode.LOGIN, "1")
            model.start()
            assertFalse(model.decline())
        }

    @Test
    fun `an app signed by someone else gets the refusal, not the list`() =
        runTest(main.dispatcher) {
            for ((trust, reason) in listOf(
                AppTrust.CHANGED to FillRefusal.APP_CHANGED,
                AppTrust.UNVERIFIED to FillRefusal.APP_UNVERIFIED,
                AppTrust.FAKE_BROWSER to FillRefusal.FAKE_BROWSER,
            )) {
                autofill.target = FillTarget.App(FakeAutofill.BANK, trust)
                for (mode in FillLaunch.Mode.entries) {
                    val model = model(mode, "1")
                    model.start()
                    assertEquals(FillStep.Refused(Where.App("Bank", FakeAutofill.BANK), reason), model.step.value)
                }
            }
            assertTrue(autofill.fills.isEmpty())
        }

    @Test
    fun `a login that is gone says so`() =
        runTest(main.dispatcher) {
            val model = model(FillLaunch.Mode.LOGIN, "missing")
            model.start()
            assertEquals(FillStep.Failed(dev.sshkeymanager.android.R.string.autofill_gone), model.step.value)
        }

    @Test
    fun `a vault that locked meanwhile locks the app, and the fill starts over after unlocking`() =
        runTest(main.dispatcher) {
            autofill.lockedNext = true
            val model = model(FillLaunch.Mode.SEARCH)
            fixture.session.load()
            model.start()
            assertEquals(FillStep.Working, model.step.value)
            assertTrue(fixture.session.vaultState.value is VaultState.Locked)

            autofill.lockedNext = false
            fixture.session.unlock("master")
            model.reset()
            model.start()
            assertTrue(model.step.value is FillStep.Pick)
        }

    @Test
    fun `filled values print without the password`() {
        assertFalse(Filled("Bank", "me", "hunter2").toString().contains("hunter2"))
    }
}
