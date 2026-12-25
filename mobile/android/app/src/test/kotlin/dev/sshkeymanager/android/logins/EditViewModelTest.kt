package dev.sshkeymanager.android.logins

import androidx.compose.foundation.text.input.setTextAndPlaceCursorAtEnd
import dev.sshkeymanager.android.FakeVault
import dev.sshkeymanager.android.MainDispatcherRule
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.SessionFixture
import dev.sshkeymanager.android.core.VaultStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class EditViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    private val fixture = SessionFixture(main.dispatcher, CoroutineScope(SupervisorJob()), VaultStatus.UNLOCKED)
    private val vault = fixture.vault

    @Test
    fun `a new entry needs a title`() {
        val model = EditViewModel(null, fixture.session)
        model.save()
        assertEquals(R.string.edit_title_required, model.uiState.value.titleError)
        assertTrue(vault.logins.isEmpty())
    }

    @Test
    fun `a new entry is saved with what was typed, and the form's secrets are wiped`() =
        runTest(main.dispatcher) {
            val model = EditViewModel(null, fixture.session)
            model.title.setTextAndPlaceCursorAtEnd("  Bank ")
            model.username.setTextAndPlaceCursorAtEnd("me")
            model.usePassword("generated!")
            model.otp.setTextAndPlaceCursorAtEnd("JBSWY3DPEHPK3PXP")
            model.save()
            val id = model.saved.first()
            assertEquals("Bank", vault.logins[id]!!.title)
            assertEquals("generated!", vault.passwords[id])
            assertTrue(id in vault.otps)
            assertEquals("", model.password.text.toString())
            assertEquals("", model.otp.text.toString())
        }

    @Test
    fun `an edit loads no password, and an empty field keeps it`() =
        runTest(main.dispatcher) {
            vault.put(FakeVault.login("1", "GitHub", "octo"), password = "hunter2")
            vault.notes["1"] = "a note"
            val model = EditViewModel("1", fixture.session)
            assertEquals("GitHub", model.title.text.toString())
            assertEquals("a note", model.notes.text.toString())
            assertEquals("", model.password.text.toString())
            assertTrue(model.uiState.value.hasPassword)
            model.title.setTextAndPlaceCursorAtEnd("GitHub (work)")
            model.save()
            assertEquals("1", model.saved.first())
            assertEquals("GitHub (work)", vault.logins["1"]!!.title)
            assertEquals("hunter2", vault.passwords["1"])
        }

    @Test
    fun `an existing 2FA secret is kept, replaced or removed as chosen`() =
        runTest(main.dispatcher) {
            vault.put(FakeVault.login("1", "GitHub"), otp = "old")
            var model = EditViewModel("1", fixture.session)
            assertTrue(model.uiState.value.hasOtp)
            model.save()
            model.saved.first()
            assertEquals("old", vault.otps["1"])

            model = EditViewModel("1", fixture.session)
            model.chooseOtp(OtpChoice.REPLACE)
            model.otp.setTextAndPlaceCursorAtEnd("JBSWY3DPEHPK3PXP")
            model.save()
            model.saved.first()
            assertEquals("JBSWY3DPEHPK3PXP", vault.otps["1"])

            model = EditViewModel("1", fixture.session)
            model.chooseOtp(OtpChoice.REMOVE)
            model.save()
            model.saved.first()
            assertFalse("1" in vault.otps)
        }

    @Test
    fun `a 2FA secret the core refuses is pointed out at its field`() {
        val model = EditViewModel(null, fixture.session)
        model.title.setTextAndPlaceCursorAtEnd("Bank")
        model.otp.setTextAndPlaceCursorAtEnd("not a key")
        model.save()
        assertEquals(R.string.edit_otp_invalid, model.uiState.value.otpError)
        assertNull(model.uiState.value.error)
        assertFalse(model.uiState.value.saving)
    }

    // A sync changes the entry while its form is open.

    private fun changing(): EditViewModel {
        vault.put(FakeVault.login("1", "Mail", "me", "old.example"), password = "old one")
        vault.notes["1"] = "a note"
        return EditViewModel("1", fixture.session)
    }

    private fun EditViewModel.clashes() = uiState.value.clashes

    /** Nothing is saved, and the user is asked about `clashes`. */
    private fun EditViewModel.asks(vararg clashes: Clash) {
        save()
        assertEquals(clashes.toList(), clashes())
        assertFalse(uiState.value.saving)
        assertNull(uiState.value.error)
        assertEquals(0, fixture.changes)
    }

    /** The form is saved without a question, or after its answer. */
    private suspend fun EditViewModel.isSaved() {
        assertEquals(emptyList<Clash>(), clashes())
        assertEquals("1", saved.first())
    }

    @Test
    fun `what only a sync changed is taken over`() =
        runTest(main.dispatcher) {
            val model = changing()
            model.notes.setTextAndPlaceCursorAtEnd("my note")
            vault.syncs("1", title = "Mail (work)", username = "you", url = "new.example", password = "theirs", otp = "theirs")
            model.save()
            model.isSaved()
            val login = vault.logins["1"]!!
            assertEquals(listOf("Mail (work)", "you", "new.example"), listOf(login.title, login.username, login.url))
            assertEquals("my note", vault.notes["1"])
            assertEquals("theirs", vault.passwords["1"])
            assertEquals("theirs", vault.otps["1"])
        }

    @Test
    fun `what both changed is the user's to choose, and theirs is saved if they say so`() =
        runTest(main.dispatcher) {
            val model = changing()
            model.username.setTextAndPlaceCursorAtEnd("mine")
            model.password.setTextAndPlaceCursorAtEnd("typed")
            vault.syncs("1", username = "theirs", password = "their password", notes = "their note")
            model.asks(Clash.USERNAME, Clash.PASSWORD)
            assertEquals("theirs", vault.logins["1"]!!.username)
            // What was typed is still there, with the rest as the sync left it.
            assertEquals("mine", model.username.text.toString())
            assertEquals("typed", model.password.text.toString())
            assertEquals("their note", model.notes.text.toString())

            model.saveMine()
            model.isSaved()
            assertEquals("mine", vault.logins["1"]!!.username)
            assertEquals("typed", vault.passwords["1"])
            assertEquals("their note", vault.notes["1"])
        }

    @Test
    fun `the other version can be taken, and the rest of the form stays`() =
        runTest(main.dispatcher) {
            val model = changing()
            model.username.setTextAndPlaceCursorAtEnd("mine")
            model.password.setTextAndPlaceCursorAtEnd("typed")
            model.notes.setTextAndPlaceCursorAtEnd("my note")
            vault.syncs("1", username = "theirs", password = "their password")
            model.asks(Clash.USERNAME, Clash.PASSWORD)
            model.takeTheirs()
            assertEquals("theirs", model.username.text.toString())
            assertEquals("", model.password.text.toString())
            assertEquals("nothing is saved yet", 0, fixture.changes)
            model.save()
            model.isSaved()
            assertEquals("theirs", vault.logins["1"]!!.username)
            assertEquals("their password", vault.passwords["1"])
            assertEquals("my note", vault.notes["1"])
        }

    @Test
    fun `who goes on editing is asked again only about a newer change`() =
        runTest(main.dispatcher) {
            val model = changing()
            model.username.setTextAndPlaceCursorAtEnd("mine")
            vault.syncs("1", username = "theirs")
            model.asks(Clash.USERNAME)
            model.keepEditing()
            assertEquals("mine", model.username.text.toString())
            vault.syncs("1", username = "theirs again")
            model.asks(Clash.USERNAME)
            model.keepEditing()
            model.save()
            model.isSaved()
            assertEquals("mine", vault.logins["1"]!!.username)
        }

    @Test
    fun `the same change on both is no question`() =
        runTest(main.dispatcher) {
            val model = changing()
            model.username.setTextAndPlaceCursorAtEnd("you ")
            model.password.setTextAndPlaceCursorAtEnd("the new one")
            vault.syncs("1", username = "you", password = "the new one")
            model.save()
            model.isSaved()
            assertEquals("you", vault.logins["1"]!!.username)
            assertEquals("the new one", vault.passwords["1"])
        }

    @Test
    fun `a 2FA secret added on both is the user's to choose`() =
        runTest(main.dispatcher) {
            val model = changing()
            model.otp.setTextAndPlaceCursorAtEnd(SECRET)
            vault.syncs("1", otp = "theirs")
            model.asks(Clash.OTP)
            assertEquals(OtpChoice.REPLACE, model.uiState.value.otpChoice)
            model.saveMine()
            model.isSaved()
            assertEquals(SECRET, vault.otps["1"])
        }

    @Test
    fun `a 2FA secret replaced on both is the user's to choose`() =
        runTest(main.dispatcher) {
            vault.put(FakeVault.login("1", "GitHub"), otp = "old")
            val model = EditViewModel("1", fixture.session)
            model.chooseOtp(OtpChoice.REPLACE)
            model.otp.setTextAndPlaceCursorAtEnd(SECRET)
            vault.syncs("1", otp = "theirs")
            model.asks(Clash.OTP)
            model.takeTheirs()
            assertEquals(OtpChoice.KEEP, model.uiState.value.otpChoice)
            assertEquals("", model.otp.text.toString())
            model.save()
            model.isSaved()
            assertEquals("theirs", vault.otps["1"])
        }

    @Test
    fun `a 2FA secret removed here and replaced there is the user's to choose, one removed on both isn't`() =
        runTest(main.dispatcher) {
            vault.put(FakeVault.login("1", "GitHub"), otp = "old")
            var model = EditViewModel("1", fixture.session)
            model.chooseOtp(OtpChoice.REMOVE)
            vault.syncs("1", otp = "theirs")
            model.asks(Clash.OTP)
            assertEquals("theirs", vault.otps["1"])

            model = EditViewModel("1", fixture.session)
            model.chooseOtp(OtpChoice.REMOVE)
            vault.syncs("1", otp = "")
            model.save()
            model.isSaved()
            assertFalse("1" in vault.otps)
        }

    @Test
    fun `an entry a sync put in the recycle bin comes back when the user saves theirs`() =
        runTest(main.dispatcher) {
            val model = changing()
            model.username.setTextAndPlaceCursorAtEnd("mine")
            vault.syncs("1", inTrash = true)
            model.asks(Clash.BIN)
            assertTrue(vault.logins["1"]!!.inTrash)
            model.saveMine()
            model.isSaved()
            assertEquals("mine", vault.logins["1"]!!.username)
            assertFalse(vault.logins["1"]!!.inTrash)
        }

    @Test
    fun `who goes on editing an entry in the recycle bin is told that saving brings it back, and it does`() =
        runTest(main.dispatcher) {
            val model = changing()
            model.username.setTextAndPlaceCursorAtEnd("mine")
            vault.syncs("1", username = "theirs", inTrash = true)
            model.asks(Clash.USERNAME, Clash.BIN)
            model.takeTheirs()
            assertTrue(model.uiState.value.inTrash)
            model.notes.setTextAndPlaceCursorAtEnd("my note")
            // Another sync changes something else meanwhile: the bin is no news.
            vault.syncs("1", url = "new.example")
            model.save()
            model.isSaved()
            assertFalse(vault.logins["1"]!!.inTrash)
            assertEquals("my note", vault.notes["1"])
            assertEquals("theirs", vault.logins["1"]!!.username)
        }

    @Test
    fun `an entry restored elsewhere meanwhile is no longer said to be in the recycle bin`() =
        runTest(main.dispatcher) {
            val model = changing()
            model.username.setTextAndPlaceCursorAtEnd("mine")
            vault.syncs("1", inTrash = true)
            model.asks(Clash.BIN)
            model.keepEditing()
            vault.syncs("1", username = "theirs", inTrash = false)
            model.asks(Clash.USERNAME)
            assertFalse(model.uiState.value.inTrash)
        }

    @Test
    fun `an entry in the recycle bin stays there when nothing was changed here`() =
        runTest(main.dispatcher) {
            val model = changing()
            vault.syncs("1", username = "theirs", inTrash = true)
            model.save()
            model.isSaved()
            assertTrue(vault.logins["1"]!!.inTrash)
            assertEquals("theirs", vault.logins["1"]!!.username)
        }

    @Test
    fun `an entry a sync deleted is gone, and what was typed stays`() {
        val model = changing()
        model.username.setTextAndPlaceCursorAtEnd("mine")
        vault.logins.clear()
        model.save()
        assertEquals(R.string.detail_gone, model.uiState.value.error)
        assertEquals("mine", model.username.text.toString())
    }

    @Test
    fun `an entry that couldn't be read is never saved over`() {
        vault.status = VaultStatus.LOCKED
        val model = changing()
        vault.status = VaultStatus.UNLOCKED
        model.title.setTextAndPlaceCursorAtEnd("Mine")
        model.save()
        assertEquals("Mail", vault.logins["1"]!!.title)
        assertEquals("me", vault.logins["1"]!!.username)
        assertEquals("it still says why", R.string.error_other, model.uiState.value.error)
    }

    /** The vault's file changed on the disk, not the entry. */
    @Test
    fun `a conflict over the file is said`() {
        val model = changing()
        model.username.setTextAndPlaceCursorAtEnd("mine")
        vault.fileChanged = true
        model.save()
        assertEquals(R.string.error_conflict, model.uiState.value.error)
        assertEquals(emptyList<Clash>(), model.clashes())
        assertFalse(model.uiState.value.saving)
    }

    private companion object {
        const val SECRET = "JBSWY3DPEHPK3PXP"
    }
}
