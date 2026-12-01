package dev.sshkeymanager.android.terminal

import dev.sshkeymanager.android.core.SshAuthPrompt
import dev.sshkeymanager.android.core.SshUnknownHost
import java.security.Signature
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * What a connection asks the user, waiting for the answer. The terminal's
 * screens show the first one as a dialog; whichever screen is up answers
 * it. A question whose connection is cancelled goes away with it.
 */
sealed interface Question {
    /** The session that asks. */
    val tab: Long

    /** A server key `known_hosts` doesn't have: trust it? */
    class UnknownHost(override val tab: Long, val host: SshUnknownHost) : Question {
        val answer = CompletableDeferred<Boolean>()
    }

    /** A password, a one-time code or another question the vault couldn't answer; `null` cancels. */
    class SignIn(override val tab: Long, val prompt: SshAuthPrompt) : Question {
        val answer = CompletableDeferred<List<String>?>()
    }

    /** The phone's key signs: the fingerprint or the screen lock confirms it. */
    class ConfirmKey(override val tab: Long, val alias: String, val user: String, val signature: Signature) : Question {
        val answer = CompletableDeferred<Signature>()
    }

    /** No user name for the server: whom to sign in as; `null` cancels. */
    class UserName(override val tab: Long, val alias: String) : Question {
        val answer = CompletableDeferred<String?>()
    }
}

/** The questions waiting, oldest first. */
class Questions {
    private val waiting = MutableStateFlow<List<Question>>(emptyList())

    /** The question to show now. */
    val all: StateFlow<List<Question>> = waiting.asStateFlow()

    /** Asks `question` and waits for its answer; cancelling the wait takes it back. */
    suspend fun <T> ask(question: Question, answer: CompletableDeferred<T>): T {
        waiting.update { it + question }
        try {
            return answer.await()
        } finally {
            waiting.update { list -> list.filterNot { it === question } }
        }
    }

    /** Takes back the questions of a session that went away. */
    fun drop(tab: Long) {
        waiting.value.filter { it.tab == tab }.forEach { question ->
            when (question) {
                is Question.UnknownHost -> question.answer.complete(false)
                is Question.SignIn -> question.answer.complete(null)
                is Question.ConfirmKey -> question.answer.cancel()
                is Question.UserName -> question.answer.complete(null)
            }
        }
    }
}
