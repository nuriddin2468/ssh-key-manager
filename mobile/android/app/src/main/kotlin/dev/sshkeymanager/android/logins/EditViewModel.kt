package dev.sshkeymanager.android.logins

import androidx.annotation.StringRes
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.text.input.setTextAndPlaceCursorAtEnd
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.sshkeymanager.android.R
import dev.sshkeymanager.android.core.CoreException
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.core.LoginDetail
import dev.sshkeymanager.android.core.LoginInput
import dev.sshkeymanager.android.ui.coreCode
import dev.sshkeymanager.android.ui.messageFor
import dev.sshkeymanager.android.vault.VaultSession
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** What happens to an entry's 2FA secret on save. */
enum class OtpChoice { KEEP, REPLACE, REMOVE }

/** What the user changed in the form and a sync has changed too since. */
enum class Clash {
    TITLE,
    USERNAME,
    PASSWORD,
    WEBSITE,
    OTP,
    NOTES,

    /** A sync moved the entry to the recycle bin. */
    BIN,
}

data class EditState(
    val loading: Boolean,
    val saving: Boolean = false,
    /** An existing entry has a password: an empty field keeps it. */
    val hasPassword: Boolean = false,
    /** An existing entry has a 2FA secret. */
    val hasOtp: Boolean = false,
    val otpChoice: OtpChoice = OtpChoice.KEEP,
    /** What the user has to choose about before this is saved. */
    val clashes: List<Clash> = emptyList(),
    /** The entry is in the recycle bin, and the form says that saving brings it back. */
    val inTrash: Boolean = false,
    @param:StringRes val titleError: Int? = null,
    @param:StringRes val otpError: Int? = null,
    @param:StringRes val error: Int? = null,
)

/**
 * A new entry (`id` null) or an existing one. An existing password is never
 * loaded into the form: the field starts empty and a new password replaces
 * it. Whatever is typed lives here only while the screen is up.
 *
 * A sync may change the entry while its form is open. Saving never writes
 * over that: what only the sync changed is taken over, and where the user
 * changed the same, they choose ([EditState.clashes]).
 */
class EditViewModel(private val id: String?, private val session: VaultSession) : ViewModel() {
    val title = TextFieldState()
    val username = TextFieldState()
    val url = TextFieldState()
    val notes = TextFieldState()
    val password = TextFieldState()
    val otp = TextFieldState()

    /** A field that shows what the entry has. */
    private class Shown(val clash: Clash, val field: TextFieldState, val of: (LoginDetail) -> String) {
        val typed get() = field.text.toString()

        fun show(entry: LoginDetail) = field.setTextAndPlaceCursorAtEnd(of(entry))
    }

    private val shown =
        listOf(
            Shown(Clash.TITLE, title) { it.login.title },
            Shown(Clash.USERNAME, username) { it.login.username },
            Shown(Clash.WEBSITE, url) { it.login.url },
            Shown(Clash.NOTES, notes) { it.notes },
        )

    private val state = MutableStateFlow(EditState(loading = id != null))
    val uiState: StateFlow<EditState> = state.asStateFlow()

    private val saves = Channel<String>(Channel.BUFFERED)

    /** The entry's id once saved. */
    val saved = saves.receiveAsFlow()

    val isNew: Boolean get() = id == null

    /** The entry as the form knows it; null for a new one, and until it is read. */
    private var seen: LoginDetail? = null

    init {
        if (id != null) {
            viewModelScope.launch {
                try {
                    val detail = session.read { login(id) }
                    seen = detail
                    shown.forEach { it.show(detail) }
                    state.update {
                        it.copy(
                            loading = false,
                            hasPassword = detail.login.hasPassword,
                            hasOtp = detail.login.hasOtp,
                            inTrash = detail.login.inTrash,
                        )
                    }
                } catch (failure: Exception) {
                    state.update { it.copy(loading = false, error = messageFor(failure)) }
                }
            }
        }
    }

    fun chooseOtp(choice: OtpChoice) {
        if (choice != OtpChoice.REPLACE) otp.clearText()
        state.update { it.copy(otpChoice = choice, otpError = null) }
    }

    /** Takes a password from the generator. */
    fun usePassword(generated: String) = password.setTextAndPlaceCursorAtEnd(generated)

    fun save() {
        val current = state.value
        // An entry that couldn't be read isn't saved over: `error` says why.
        if (current.saving || current.loading || (id != null && seen == null)) return
        if (title.text.isBlank()) {
            state.update { it.copy(titleError = R.string.edit_title_required) }
            return
        }
        state.update { it.copy(saving = true, clashes = emptyList(), titleError = null, otpError = null, error = null) }
        viewModelScope.launch {
            try {
                val saved = seen?.let { saveOver(it) } ?: if (id == null) add() else null
                if (saved == null) {
                    state.update { it.copy(saving = false) }
                    return@launch
                }
                wipe()
                saves.send(saved)
            } catch (failure: Exception) {
                val otpRefused = failure.coreCode == ErrorCode.INVALID_INPUT && !input().otp.isNullOrEmpty()
                state.update {
                    it.copy(
                        saving = false,
                        otpError = if (otpRefused) R.string.edit_otp_invalid else null,
                        error =
                            when {
                                otpRefused -> null
                                failure.coreCode == ErrorCode.NOT_FOUND -> R.string.detail_gone
                                else -> messageFor(failure)
                            },
                    )
                }
            }
        }
    }

    /** The user keeps what they typed where a sync changed the same. */
    fun saveMine() {
        keepEditing()
        save()
    }

    /** What clashes becomes as the sync left it; the rest stays as typed, and nothing is saved yet. */
    fun takeTheirs() {
        val entry = seen ?: return
        val clashes = state.value.clashes
        shown.filter { it.clash in clashes }.forEach { it.show(entry) }
        if (Clash.PASSWORD in clashes) password.clearText()
        if (Clash.OTP in clashes) chooseOtp(OtpChoice.KEEP)
        keepEditing()
    }

    /** The user goes on editing, and knows of the clashes now: the next save has what the form shows. */
    fun keepEditing() = state.update { it.copy(clashes = emptyList()) }

    private suspend fun add(): String {
        val input = input()
        return session.change { addLogin(input) }
    }

    /**
     * Saves the form over the entry as it was `known`, and gives its id. If a
     * sync changed it since, takes that over and tries again; null where the
     * user has to choose first.
     */
    private suspend fun saveOver(known: LoginDetail): String? {
        val id = known.login.id
        val input = input()
        val restore = state.value.inTrash
        try {
            session.change { updateLogin(known, input, restore) }
            return id
        } catch (failure: CoreException.Failed) {
            if (failure.code != ErrorCode.CONFLICT) throw failure
            val now = session.read { login(id) }
            // The vault's file changed on the disk then, not the entry.
            if (now == known) throw failure
            val clashes = takeOver(known, now)
            state.update { it.copy(clashes = clashes) }
            return when {
                clashes.isNotEmpty() -> null
                changes(now) -> saveOver(now)
                // Nothing of the user's is left to save, nor to take out of the recycle bin for.
                else -> id
            }
        }
    }

    /**
     * Goes on from the entry as it is `now`, not as it was `known`: takes over
     * what the user hasn't changed here, and gives what they have.
     */
    private suspend fun takeOver(known: LoginDetail, now: LoginDetail): List<Clash> {
        val typed = password.text.toString()
        val otherPassword =
            typed.isNotEmpty() && now.passwordMark != known.passwordMark &&
                session.read { password(now.login.id) != typed }
        seen = now

        val clashes = mutableListOf<Clash>()
        for (part in shown) {
            val (before, theirs) = part.of(known) to part.of(now)
            when {
                theirs == before -> Unit
                part.typed == before -> part.show(now)
                part.typed.trim() != theirs.trim() -> clashes += part.clash
            }
        }
        if (otherPassword) clashes += Clash.PASSWORD
        if (now.otpMark != known.otpMark && changesOtp(now)) clashes += Clash.OTP
        if (now.login.inTrash && !known.login.inTrash && changes(now)) clashes += Clash.BIN
        state.update {
            it.copy(
                hasPassword = now.login.hasPassword,
                hasOtp = now.login.hasOtp,
                otpChoice =
                    when {
                        !now.login.hasOtp -> OtpChoice.KEEP
                        // Typed for an entry that had none, it would replace one now.
                        otp.text.isNotBlank() -> OtpChoice.REPLACE
                        else -> it.otpChoice
                    },
                inTrash = now.login.inTrash,
            )
        }
        return clashes.sorted()
    }

    /** Whether the form has anything to save over `entry`. */
    private fun changes(entry: LoginDetail) =
        password.text.isNotEmpty() || changesOtp(entry) || shown.any { it.typed != it.of(entry) }

    private fun changesOtp(entry: LoginDetail) =
        otp.text.isNotBlank() || (entry.login.hasOtp && state.value.otpChoice == OtpChoice.REMOVE)

    private fun input(): LoginInput {
        val current = state.value
        val typedOtp = otp.text.toString().trim()
        val otpChange =
            when {
                !current.hasOtp -> typedOtp.ifEmpty { null }
                current.otpChoice == OtpChoice.REMOVE -> ""
                current.otpChoice == OtpChoice.REPLACE -> typedOtp.ifEmpty { null }
                else -> null
            }
        return LoginInput(
            title = title.text.toString().trim(),
            username = username.text.toString().trim(),
            url = url.text.toString().trim(),
            notes = notes.text.toString(),
            // An empty field keeps the current password (none for a new entry).
            password = password.text.toString().ifEmpty { null },
            otp = otpChange,
        )
    }

    private fun wipe() {
        password.clearText()
        otp.clearText()
    }

    override fun onCleared() {
        wipe()
        listOf(title, username, url, notes).forEach(TextFieldState::clearText)
    }
}
