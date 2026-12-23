package dev.sshkeymanager.android.setup

import androidx.compose.foundation.text.input.setTextAndPlaceCursorAtEnd
import dev.sshkeymanager.android.FakePrompter
import dev.sshkeymanager.android.MainDispatcherRule
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.SessionFixture
import dev.sshkeymanager.android.biometric.PromptException
import dev.sshkeymanager.android.biometric.PromptText
import dev.sshkeymanager.android.core.PasswordOptions
import dev.sshkeymanager.android.core.VaultStatus
import dev.sshkeymanager.android.generator.PasswordTools
import dev.sshkeymanager.android.promptText
import dev.sshkeymanager.android.ui.UiText
import dev.sshkeymanager.android.unlock.Recovery
import dev.sshkeymanager.android.unlock.UnlockState
import dev.sshkeymanager.android.unlock.UnlockViewModel
import dev.sshkeymanager.android.vault.VaultState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class SetupAndUnlockTest {
    @get:Rule val main = MainDispatcherRule()

    private object Tools : PasswordTools {
        override fun generate(options: PasswordOptions) = ""

        override fun strength(password: String) = password.length.coerceAtMost(4)
    }

    private fun fixture(status: VaultStatus) = SessionFixture(main.dispatcher, CoroutineScope(SupervisorJob()), status)

    @Test
    fun `the master password must be typed twice the same`() =
        runTest(main.dispatcher) {
            val f = fixture(VaultStatus.RECEIVED)
            f.session.load()
            val model = SetupViewModel(f.session, Tools)
            model.submit()
            assertEquals(R.string.setup_empty, model.uiState.value.error)
            model.master.setTextAndPlaceCursorAtEnd("one")
            model.repeat.setTextAndPlaceCursorAtEnd("two")
            model.submit()
            assertEquals(R.string.setup_mismatch, model.uiState.value.error)
            assertEquals(VaultState.Received, f.session.vaultState.value)

            model.repeat.setTextAndPlaceCursorAtEnd("one")
            model.submit()
            assertEquals(VaultState.Unlocked, f.session.vaultState.value)
            assertEquals("", model.master.text.toString())
            assertEquals("", model.repeat.text.toString())
            assertEquals(0, model.strength(""))
        }

    @Test
    fun `a wrong master password says so and keeps what was typed`() =
        runTest(main.dispatcher) {
            val f = fixture(VaultStatus.LOCKED)
            f.session.load()
            val model = UnlockViewModel(f.session, Tools)
            model.password.setTextAndPlaceCursorAtEnd("wrong")
            model.unlock()
            assertEquals(UiText.Res(R.string.error_wrong_master), model.uiState.value.error)
            assertEquals("wrong", model.password.text.toString())

            model.password.setTextAndPlaceCursorAtEnd("master")
            model.unlock()
            assertEquals(VaultState.Unlocked, f.session.vaultState.value)
            assertEquals("", model.password.text.toString())
            assertNull(model.uiState.value.error)
        }

    private fun UnlockViewModel.typed() = listOf(password, recoveryKey, newMaster, repeat).map { it.text.toString() }

    @Test
    fun `the recovery key comes with a new master password`() =
        runTest(main.dispatcher) {
            val f = fixture(VaultStatus.LOCKED)
            f.session.load()
            val model = UnlockViewModel(f.session, Tools)
            model.password.setTextAndPlaceCursorAtEnd("forgotten")
            model.unlock()
            assertEquals(false, model.uiState.value.mismatch)
            model.useRecoveryKey()
            assertEquals(UnlockState(recovery = Recovery.NEW_MASTER), model.uiState.value)

            fun error() = model.uiState.value.error
            model.recover(Recovery.NEW_MASTER)
            assertEquals(UiText.Res(R.string.recover_empty), error())
            model.recoveryKey.setTextAndPlaceCursorAtEnd("another key")
            model.recover(Recovery.NEW_MASTER)
            assertEquals(UiText.Res(R.string.setup_empty), error())
            model.newMaster.setTextAndPlaceCursorAtEnd("new")
            model.recover(Recovery.NEW_MASTER)
            assertEquals(UiText.Res(R.string.setup_mismatch), error())
            assertEquals(false, model.uiState.value.wrongKey)
            model.repeat.setTextAndPlaceCursorAtEnd("new")
            model.recover(Recovery.NEW_MASTER)
            assertEquals(UiText.Res(R.string.error_wrong_recovery), error())
            assertEquals(true, model.uiState.value.wrongKey)
            assertEquals(Recovery.NEW_MASTER, model.uiState.value.recovery)

            model.recoveryKey.setTextAndPlaceCursorAtEnd("recovery-key")
            model.recover(Recovery.NEW_MASTER)
            assertEquals(VaultState.Unlocked, f.session.vaultState.value)
            assertEquals("new", f.vault.master)
            assertEquals(UnlockState(), model.uiState.value)
            assertEquals(List(4) { "" }, model.typed())
        }

    @Test
    fun `what was typed goes once the vault opens elsewhere or the app goes unused`() =
        runTest(main.dispatcher) {
            val f = fixture(VaultStatus.LOCKED)
            f.session.load()
            val model = UnlockViewModel(f.session, Tools)
            fun type() {
                model.useRecoveryKey()
                listOf(model.recoveryKey, model.newMaster, model.repeat).forEach { it.setTextAndPlaceCursorAtEnd("typed") }
            }
            // Unused, with nothing typed in it: the form stays, for the key to
            // be fetched, also after a wrong master password.
            model.password.setTextAndPlaceCursorAtEnd("wrong")
            model.unlock()
            model.useRecoveryKey()
            assertEquals(List(4) { "" }, model.typed())
            f.clock.now += f.settings.lockAfter.millis
            f.session.lockIfDue()
            assertEquals(Recovery.NEW_MASTER, model.uiState.value.recovery)

            type()
            f.session.touch()
            f.session.lockIfDue()
            assertEquals("typed", model.recoveryKey.text.toString())
            f.clock.now += f.settings.lockAfter.millis
            f.session.lockIfDue()
            assertEquals(List(4) { "" }, model.typed())
            assertEquals(UnlockState(), model.uiState.value)

            // As the lock screen over another app does, for autofill.
            type()
            f.session.unlock("master")
            assertEquals(List(4) { "" }, model.typed())
            assertEquals(UnlockState(), model.uiState.value)
        }

    @Test
    fun `a newer recovery key that waits points to the one before`() =
        runTest(main.dispatcher) {
            val f = fixture(VaultStatus.LOCKED)
            f.session.load()
            f.newerKeyWaits = true
            val model = UnlockViewModel(f.session, Tools)
            model.recoveryKey.setTextAndPlaceCursorAtEnd("newer key")
            model.newMaster.setTextAndPlaceCursorAtEnd("new")
            model.repeat.setTextAndPlaceCursorAtEnd("new")
            model.recover(Recovery.NEW_MASTER)
            assertEquals(UiText.Res(R.string.error_newer_recovery), model.uiState.value.error)
            assertEquals(true, model.uiState.value.wrongKey)
        }

    @Test
    fun `a key slots file lost meanwhile asks for the recovery key without an error`() =
        runTest(main.dispatcher) {
            val f = fixture(VaultStatus.LOCKED)
            f.session.load()
            f.vault.hasMasterPassword = false
            val model = UnlockViewModel(f.session, Tools)
            model.password.setTextAndPlaceCursorAtEnd("master")
            model.unlock()
            assertEquals(true, (f.session.vaultState.value as VaultState.Locked).recoveryOnly)
            assertEquals(UnlockState(), model.uiState.value)
        }

    @Test
    fun `a fingerprint finds a lost key slots file without an error too`() =
        runTest(main.dispatcher) {
            val f = fixture(VaultStatus.LOCKED)
            f.session.load()
            f.session.unlock("master")
            f.session.enableFingerprint(FakePrompter(), PromptText("title", null, "cancel"))
            f.session.lock().join()
            f.vault.hasMasterPassword = false
            val model = UnlockViewModel(f.session, Tools)
            model.unlockWithFingerprint(FakePrompter(), PromptText("title", null, "cancel"))
            assertEquals(true, (f.session.vaultState.value as VaultState.Locked).recoveryOnly)
            assertEquals(UnlockState(), model.uiState.value)
        }

    @Test
    fun `files that don't go together need the recovery key alone`() =
        runTest(main.dispatcher) {
            val f = fixture(VaultStatus.LOCKED)
            f.session.load()
            f.vault.mismatch = true
            val model = UnlockViewModel(f.session, Tools)
            model.password.setTextAndPlaceCursorAtEnd("master")
            model.unlock()
            assertEquals(UnlockState(error = UiText.Res(R.string.error_keys_mismatch), mismatch = true), model.uiState.value)

            // Another one typed since isn't known to be right.
            model.password.setTextAndPlaceCursorAtEnd("master2")
            model.useRecoveryKey()
            assertEquals(Recovery.NEW_MASTER, model.uiState.value.recovery)
            model.useMasterPassword()
            assertEquals(UnlockState(), model.uiState.value)
            assertEquals(List(4) { "" }, model.typed())

            model.password.setTextAndPlaceCursorAtEnd("master")
            model.unlock()
            model.useRecoveryKey()
            assertEquals(Recovery.SAME_MASTER, model.uiState.value.recovery)
            model.recoveryKey.setTextAndPlaceCursorAtEnd("recovery-key")
            model.recover(Recovery.SAME_MASTER)
            assertEquals(VaultState.Unlocked, f.session.vaultState.value)
            assertEquals("master", f.vault.master)
        }

    @Test
    fun `a cancelled prompt is no error, a locked-out sensor points to the master password`() =
        runTest(main.dispatcher) {
            val f = fixture(VaultStatus.LOCKED)
            f.session.load()
            f.session.unlock("master")
            f.session.enableFingerprint(FakePrompter(), promptText)
            f.session.lock()
            val model = UnlockViewModel(f.session, Tools)
            model.unlockWithFingerprint(FakePrompter(PromptException(PromptException.Reason.CANCELLED)), promptText)
            assertNull(model.uiState.value.error)
            model.unlockWithFingerprint(FakePrompter(PromptException(PromptException.Reason.LOCKED_OUT)), promptText)
            assertEquals(UiText.Res(R.string.error_fingerprint_lockout), model.uiState.value.error)
            model.unlockWithFingerprint(FakePrompter(), promptText)
            assertEquals(VaultState.Unlocked, f.session.vaultState.value)
        }
}
