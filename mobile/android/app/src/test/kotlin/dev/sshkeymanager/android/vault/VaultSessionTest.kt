package dev.sshkeymanager.android.vault

import dev.sshkeymanager.android.SessionFixture
import dev.sshkeymanager.android.biometric.Availability
import dev.sshkeymanager.android.biometric.FingerprintException
import dev.sshkeymanager.android.biometric.FingerprintUnlock
import dev.sshkeymanager.android.biometric.PromptException
import dev.sshkeymanager.android.core.CoreException
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.core.VaultStatus
import dev.sshkeymanager.android.promptText
import dev.sshkeymanager.android.FakePrompter
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class VaultSessionTest {
    private val dispatcher = StandardTestDispatcher()
    private val scope = TestScope(dispatcher)

    private fun fixture(status: VaultStatus = VaultStatus.LOCKED) = SessionFixture(dispatcher, scope.backgroundScope, status)

    private suspend fun expectCode(code: ErrorCode, block: suspend () -> Unit) {
        try {
            block()
            fail("no $code")
        } catch (error: CoreException.Failed) {
            assertEquals(code, error.code)
        }
    }

    @Test
    fun `the state follows the core`() =
        scope.runTest {
            for ((status, expected) in listOf(
                VaultStatus.MISSING to VaultState.Missing,
                VaultStatus.RECEIVED to VaultState.Received,
                VaultStatus.UNLOCKED to VaultState.Unlocked,
            )) {
                val f = fixture(status)
                f.session.load()
                assertEquals(expected, f.session.vaultState.value)
            }
            val f = fixture()
            f.session.load()
            assertEquals(VaultState.Locked(LockReason.OTHER, FingerprintState.OFF), f.session.vaultState.value)
        }

    @Test
    fun `setting the phone's master password opens the vault and offers the fingerprint`() =
        scope.runTest {
            val f = fixture(VaultStatus.RECEIVED)
            f.session.load()
            f.session.setMasterPassword("new master")
            assertEquals(VaultState.Unlocked, f.session.vaultState.value)
            assertEquals(FingerprintOffer.NEW, f.session.fingerprintOffer.value)
            assertNotNull("the password counts as typed", f.uses.last)
        }

    @Test
    fun `no offer on a phone without a fingerprint, nor once declined`() =
        scope.runTest {
            val f = fixture()
            f.keys.availability = Availability.NONE_ENROLLED
            f.session.load()
            f.session.unlock("master")
            assertNull(f.session.fingerprintOffer.value)

            f.keys.availability = Availability.AVAILABLE
            f.session.lock()
            f.session.unlock("master")
            assertEquals(FingerprintOffer.NEW, f.session.fingerprintOffer.value)
            f.session.declineFingerprint()
            f.session.lock()
            f.session.unlock("master")
            assertNull(f.session.fingerprintOffer.value)
        }

    @Test
    fun `a screen made anew doesn't read the state again`() =
        scope.runTest {
            val f = fixture()
            f.session.start()
            f.session.unlock("master")
            f.session.lock()
            f.session.start()
            assertEquals(LockReason.MANUAL, (f.session.vaultState.value as VaultState.Locked).reason)
        }

    @Test
    fun `a wrong master password leaves it locked`() =
        scope.runTest {
            val f = fixture()
            f.session.load()
            expectCode(ErrorCode.WRONG_PASSPHRASE) { f.session.unlock("wrong") }
            assertTrue(f.session.vaultState.value is VaultState.Locked)
        }

    @Test
    fun `locking drops the vault in the core, clears a copied secret and the lock job`() =
        scope.runTest {
            val f = fixture()
            f.session.load()
            f.session.unlock("master")
            f.session.appBackground()
            assertTrue(Deadline.LOCK in f.deadlines.scheduled)
            f.session.lock()
            // The app shows it locked at once; the core is told on its own thread.
            assertEquals(VaultState.Locked(LockReason.MANUAL, FingerprintState.OFF), f.session.vaultState.value)
            assertEquals(0, f.vault.lockCalls)
            runCurrent()
            assertEquals(1, f.vault.lockCalls)
            assertFalse(f.vault.isUnlocked())
            assertEquals(1, f.clipboard.cleared)
            assertFalse(Deadline.LOCK in f.deadlines.scheduled)
            assertEquals(VaultState.Locked(LockReason.MANUAL, FingerprintState.OFF), f.session.vaultState.value)
        }

    @Test
    fun `it locks after the set time without use, not before`() =
        scope.runTest {
            val f = fixture()
            f.session.load()
            f.session.unlock("master")
            f.clock.now += 50_000
            f.session.touch()
            f.clock.now += 50_000
            f.session.lockIfDue()
            assertEquals(VaultState.Unlocked, f.session.vaultState.value)
            f.clock.now += 10_000
            f.session.lockIfDue()
            assertEquals(LockReason.IDLE, (f.session.vaultState.value as VaultState.Locked).reason)
        }

    @Test
    fun `in the background a job locks it when its time comes`() =
        scope.runTest {
            val f = fixture()
            f.settings.lockAfter = LockAfter.SECONDS_30
            f.session.load()
            f.session.unlock("master")
            f.clock.now += 10_000
            f.session.appBackground()
            // 20 seconds left, and a second so that it's due when the job runs.
            assertEquals(21_000L, f.deadlines.scheduled[Deadline.LOCK])

            // Started a little early: it runs again later.
            f.clock.now += 19_000
            f.session.lockDeadline()
            assertEquals(VaultState.Unlocked, f.session.vaultState.value)
            assertEquals(2_000L, f.deadlines.scheduled[Deadline.LOCK])

            f.clock.now += 2_000
            f.session.lockDeadline()
            assertEquals(LockReason.IDLE, (f.session.vaultState.value as VaultState.Locked).reason)
        }

    @Test
    fun `coming back after too long locks at once`() =
        scope.runTest {
            val f = fixture()
            f.session.load()
            f.session.unlock("master")
            f.session.appBackground()
            f.clock.now += 61_000
            f.session.appForeground()
            assertEquals(LockReason.IDLE, (f.session.vaultState.value as VaultState.Locked).reason)
            assertFalse(Deadline.LOCK in f.deadlines.scheduled)
        }

    @Test
    fun `a vault the core found locked locks the app too`() =
        scope.runTest {
            val f = fixture()
            f.session.load()
            f.session.unlock("master")
            f.vault.status = VaultStatus.LOCKED
            expectCode(ErrorCode.VAULT_LOCKED) { f.session.read { logins() } }
            assertEquals(LockReason.OTHER, (f.session.vaultState.value as VaultState.Locked).reason)
        }

    @Test
    fun `changes are counted for the screens to read again`() =
        scope.runTest {
            val f = fixture()
            f.session.load()
            f.session.unlock("master")
            val before = f.session.changes.value
            f.session.change { addLogin(dev.sshkeymanager.android.core.LoginInput(title = "A")) }
            assertEquals(before + 1, f.session.changes.value)
        }

    @Test
    fun `fingerprint unlock wraps the slot key and unwraps it after the prompt`() =
        scope.runTest {
            val f = fixture()
            val prompter = FakePrompter()
            f.session.load()
            f.session.unlock("master")
            f.session.enableFingerprint(prompter, promptText)
            assertEquals(1, prompter.shown)
            val link = f.links.stored!!
            assertEquals("vault-1", link.vaultId)
            assertTrue(link.slotId in f.vault.slots)
            assertFalse("the key is stored wrapped", link.wrapped.contentEquals(f.vault.slots[link.slotId]))
            assertTrue(f.keys.keys.containsKey(FingerprintUnlock.alias("vault-1")))
            assertEquals(Availability.AVAILABLE to true, f.session.fingerprintStatus())

            f.session.lock()
            assertEquals(FingerprintState.READY, (f.session.vaultState.value as VaultState.Locked).fingerprint)
            f.session.unlockWithFingerprint(prompter, promptText)
            assertEquals(VaultState.Unlocked, f.session.vaultState.value)
            assertArrayEquals(f.vault.slots[link.slotId], f.vault.unlockedWithKey)
        }

    @Test
    fun `turning it on again replaces the phone's old slot, and turning it off removes it`() =
        scope.runTest {
            val f = fixture()
            f.session.load()
            f.session.unlock("master")
            f.session.enableFingerprint(FakePrompter(), promptText)
            val first = f.links.stored!!.slotId
            f.session.enableFingerprint(FakePrompter(), promptText)
            assertEquals(listOf(f.links.stored!!.slotId), f.vault.slots.keys.toList())
            assertFalse(first in f.vault.slots)

            f.session.disableFingerprint()
            assertTrue(f.vault.slots.isEmpty())
            assertNull(f.links.stored)
            assertTrue(f.keys.keys.isEmpty())
        }

    @Test
    fun `a cancelled prompt turns nothing on`() =
        scope.runTest {
            val f = fixture()
            f.session.load()
            f.session.unlock("master")
            try {
                f.session.enableFingerprint(FakePrompter(PromptException(PromptException.Reason.CANCELLED)), promptText)
                fail("turned on")
            } catch (_: PromptException) {
            }
            assertTrue(f.vault.slots.isEmpty())
            assertNull(f.links.stored)
        }

    @Test
    fun `the master password comes first after a restart and once a week`() =
        scope.runTest {
            val f = fixture()
            f.session.load()
            f.session.unlock("master")
            f.session.enableFingerprint(FakePrompter(), promptText)

            f.clock.bootCount++
            f.session.lock()
            assertEquals(FingerprintState.AFTER_RESTART, (f.session.vaultState.value as VaultState.Locked).fingerprint)
            f.session.unlock("master")

            f.clock.now += PasswordPolicy.WEEK
            f.session.lock()
            assertEquals(FingerprintState.WEEKLY, (f.session.vaultState.value as VaultState.Locked).fingerprint)
            f.session.unlock("master")
            f.session.lock()
            assertEquals(FingerprintState.READY, (f.session.vaultState.value as VaultState.Locked).fingerprint)
        }

    @Test
    fun `a new fingerprint turns it off until the master password and a new yes`() =
        scope.runTest {
            val f = fixture()
            f.session.load()
            f.session.unlock("master")
            f.session.enableFingerprint(FakePrompter(), promptText)
            val slot = f.links.stored!!.slotId
            f.session.lock()

            // Keystore invalidated the key when a fingerprint was enrolled.
            f.keys.invalidated += FingerprintUnlock.alias("vault-1")
            try {
                f.session.unlockWithFingerprint(FakePrompter(), promptText)
                fail("opened")
            } catch (error: FingerprintException) {
                assertEquals(FingerprintException.Reason.CHANGED, error.reason)
            }
            assertEquals(FingerprintState.CHANGED, (f.session.vaultState.value as VaultState.Locked).fingerprint)
            assertNull(f.links.stored)
            assertTrue("the slot waits for the vault to be open", slot in f.vault.slots)

            f.session.unlock("master")
            assertFalse("removed once the vault opened", slot in f.vault.slots)
            assertEquals(FingerprintOffer.AGAIN, f.session.fingerprintOffer.value)
        }

    /** A session with fingerprint unlock on, locked. */
    private suspend fun fingerprintOn(): SessionFixture {
        val f = fixture()
        f.session.load()
        f.session.unlock("master")
        f.session.enableFingerprint(FakePrompter(), promptText)
        f.session.lock()
        scope.runCurrent()
        return f
    }

    private suspend fun expectFingerprint(reason: FingerprintException.Reason, f: SessionFixture, prompter: FakePrompter = FakePrompter()) {
        try {
            f.session.unlockWithFingerprint(prompter, promptText)
            fail("opened")
        } catch (error: FingerprintException) {
            assertEquals(reason, error.reason)
        }
    }

    private fun SessionFixture.fingerprintState() = (session.vaultState.value as VaultState.Locked).fingerprint

    @Test
    fun `a slot gone from the vault turns fingerprint unlock off as gone`() =
        scope.runTest {
            val f = fingerprintOn()
            val slot = f.links.stored!!.slotId
            f.vault.slots.clear()
            expectFingerprint(FingerprintException.Reason.GONE, f)
            assertNull(f.links.stored)
            assertEquals(FingerprintState.GONE, f.fingerprintState())
            assertEquals(slot, f.links.staleSlot)
        }

    @Test
    fun `a Keystore key gone turns it off as gone, not as a new fingerprint`() =
        scope.runTest {
            val f = fingerprintOn()
            f.keys.keys.clear()
            expectFingerprint(FingerprintException.Reason.GONE, f)
            assertEquals(FingerprintState.GONE, f.fingerprintState())
            f.session.unlock("master")
            assertEquals("offered as new", FingerprintOffer.NEW, f.session.fingerprintOffer.value)
        }

    @Test
    fun `a new recovery key goes in with the master password, and the fingerprint is offered again`() =
        scope.runTest {
            val f = fingerprintOn()
            val typed = mutableListOf<String>()
            f.useRecoveryKey = { master ->
                assertTrue("the core has the vault open", f.vault.isUnlocked())
                typed += master
                f.vault.slots.clear()
                true
            }
            // A wrong password never gets there, nor does a fingerprint.
            expectCode(ErrorCode.WRONG_PASSPHRASE) { f.session.unlock("wrong") }
            f.session.unlockWithFingerprint(FakePrompter(), promptText)
            assertEquals(emptyList<String>(), typed)
            f.session.lock()

            val changes = f.changes
            f.session.unlock("master")
            assertEquals("the other devices are to hear of it", changes + 1, f.changes)
            assertEquals(listOf("master"), typed)
            assertEquals(VaultState.Unlocked, f.session.vaultState.value)
            assertEquals(FingerprintOffer.NEW_KEY, f.session.fingerprintOffer.value)
            assertNull(f.links.stored)
            assertEquals(emptySet<String>(), f.keys.keys.keys)
        }

    @Test
    fun `a new recovery key that doesn't go in leaves the vault open and the fingerprint on`() =
        scope.runTest {
            val f = fingerprintOn()
            f.useRecoveryKey = { throw CoreException.Failed(ErrorCode.IO, "the disk is full") }
            f.session.unlock("master")
            assertEquals(VaultState.Unlocked, f.session.vaultState.value)
            assertNull(f.session.fingerprintOffer.value)
            assertNotNull(f.links.stored)
        }

    @Test
    fun `the recovery key opens the vault as the master password does`() =
        scope.runTest {
            val f = fingerprintOn()
            f.clock.now += PasswordPolicy.WEEK
            f.session.appForeground()
            assertEquals(FingerprintState.WEEKLY, f.fingerprintState())
            expectCode(ErrorCode.WRONG_PASSPHRASE) { f.session.recover("another key", "new master") }
            assertEquals(FingerprintState.WEEKLY, f.fingerprintState())

            f.session.recover("recovery-key", "new master")
            assertEquals(VaultState.Unlocked, f.session.vaultState.value)
            assertNotNull("the fingerprint stays on", f.links.stored)
            f.session.lock().join()
            assertEquals(FingerprintState.READY, f.fingerprintState())
            expectCode(ErrorCode.WRONG_PASSPHRASE) { f.session.unlock("master") }
            f.session.unlock("new master")
        }

    @Test
    fun `a new recovery key that waits goes in after the one before opened the vault`() =
        scope.runTest {
            val f = fingerprintOn()
            val changes = f.changes
            f.useRecoveryKey = { master ->
                assertEquals("new master", master)
                f.vault.slots.clear()
                true
            }
            f.session.recover("recovery-key", "new master")
            assertEquals(FingerprintOffer.NEW_KEY, f.session.fingerprintOffer.value)
            assertNull(f.links.stored)
            assertEquals(changes + 1, f.changes)
        }

    @Test
    fun `a lost key slots file takes the fingerprint's slot, which is offered again`() =
        scope.runTest {
            val f = fingerprintOn()
            assertEquals(1, f.keys.keys.size)
            // While the app runs: known once the vault doesn't open.
            f.vault.hasMasterPassword = false
            assertFalse((f.session.vaultState.value as VaultState.Locked).recoveryOnly)
            expectCode(ErrorCode.NOT_FOUND) { f.session.unlockWithFingerprint(FakePrompter(), promptText) }
            assertTrue((f.session.vaultState.value as VaultState.Locked).recoveryOnly)
            assertNotNull("the vault's trouble, not the fingerprint's", f.links.stored)

            f.session.recover("recovery-key", "new master")
            assertNull(f.links.stored)
            assertEquals("its Keystore key goes", 0, f.keys.keys.size)
            assertEquals(FingerprintOffer.NEW, f.session.fingerprintOffer.value)
            f.session.enableFingerprint(FakePrompter(), promptText)
            f.session.lock().join()
            f.session.unlockWithFingerprint(FakePrompter(), promptText)
        }

    @Test
    fun `the lock screen hears that the app went unused`() =
        scope.runTest {
            val f = fixture()
            f.session.load()
            var idle = 0
            backgroundScope.launch { f.session.idle.collect { idle++ } }
            runCurrent()
            f.session.appForeground()
            f.clock.now += f.settings.lockAfter.millis - 1
            f.session.lockIfDue()
            runCurrent()
            assertEquals(0, idle)
            f.session.touch()
            f.session.appBackground()
            f.clock.now += f.settings.lockAfter.millis
            f.session.appForeground()
            f.session.appBackground()
            runCurrent()
            assertEquals(1, idle)
        }

    @Test
    fun `a vault without a master password says that only the recovery key opens it`() =
        scope.runTest {
            val f = fixture()
            f.vault.hasMasterPassword = false
            f.session.load()
            assertEquals(VaultState.Locked(LockReason.OTHER, FingerprintState.OFF, recoveryOnly = true), f.session.vaultState.value)
            f.session.recover("recovery-key", "master")
            f.session.lock().join()
            f.session.load()
            assertEquals(VaultState.Locked(LockReason.OTHER, FingerprintState.OFF), f.session.vaultState.value)
        }

    @Test
    fun `a slot under another recovery key than the vault turns itself off`() =
        scope.runTest {
            val f = fingerprintOn()
            f.vault.deviceFailure = ErrorCode.NOT_FOUND
            expectFingerprint(FingerprintException.Reason.GONE, f)
            assertEquals(FingerprintState.GONE, f.fingerprintState())
            assertNull(f.links.stored)
            assertEquals("still in the vault", 1, f.vault.slots.size)
            // It leaves the vault with the next unlock, and is offered again.
            f.session.unlock("master")
            assertEquals(0, f.vault.slots.size)
            assertEquals(FingerprintOffer.NEW, f.session.fingerprintOffer.value)
        }

    @Test
    fun `other failures are errors and leave fingerprint unlock on`() =
        scope.runTest {
            val f = fingerprintOn()
            f.keys.failure = java.security.GeneralSecurityException("Keystore is busy")
            try {
                f.session.unlockWithFingerprint(FakePrompter(), promptText)
                fail("opened")
            } catch (_: java.security.GeneralSecurityException) {
            }
            f.keys.failure = null
            // A key slots file the core can't read: the vault's trouble, not the fingerprint's.
            f.vault.deviceFailure = ErrorCode.IO
            expectCode(ErrorCode.IO) { f.session.unlockWithFingerprint(FakePrompter(), promptText) }
            assertNotNull(f.links.stored)
            assertEquals(FingerprintState.READY, f.fingerprintState())
        }

    @Test
    fun `fingerprint unlock is refused when the master password comes first`() =
        scope.runTest {
            val f = fingerprintOn()
            assertEquals(FingerprintState.READY, f.fingerprintState())
            // The vault locked just before the week was up; the user is back the next day.
            f.clock.now += PasswordPolicy.WEEK
            val prompter = FakePrompter()
            expectFingerprint(FingerprintException.Reason.PASSWORD_FIRST, f, prompter)
            assertEquals("no prompt shown", 0, prompter.shown)
            assertEquals(FingerprintState.WEEKLY, f.fingerprintState())
            assertFalse(f.vault.isUnlocked())

            f.clock.bootCount++
            expectFingerprint(FingerprintException.Reason.PASSWORD_FIRST, f)
            assertEquals(FingerprintState.AFTER_RESTART, f.fingerprintState())
        }

    @Test
    fun `coming back says again whether the fingerprint may open the vault`() =
        scope.runTest {
            val f = fingerprintOn()
            f.clock.now += PasswordPolicy.WEEK
            assertEquals(FingerprintState.READY, f.fingerprintState())
            f.session.appForeground()
            assertEquals(FingerprintState.WEEKLY, f.fingerprintState())
        }

    @Test
    fun `a vault opened while the app is away gets its lock job`() =
        scope.runTest {
            val f = fixture()
            f.session.load()
            f.session.appForeground()
            f.session.unlock("master")
            assertFalse("on screen, the timer does it", Deadline.LOCK in f.deadlines.scheduled)
            f.session.lock()
            f.session.appBackground()
            f.session.unlock("master")
            assertTrue(Deadline.LOCK in f.deadlines.scheduled)
        }
}
