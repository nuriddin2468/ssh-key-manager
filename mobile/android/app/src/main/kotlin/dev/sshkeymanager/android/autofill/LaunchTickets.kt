package dev.sshkeymanager.android.autofill

import java.security.SecureRandom

/**
 * One ticket per suggestion, so a suggestion opens [AutofillActivity] for a
 * silent fill once. The app that asked for suggestions gets the one the user
 * picks as an `IntentSender`, and could send it again later; a ticket is
 * taken the first time, so the next opening finds none, and asks the user
 * even for a login that would fill without asking.
 *
 * Kept in this process only: a ticket from a process that ended is unknown,
 * which asks too. At most [MAX] are kept, the oldest dropped first.
 */
object LaunchTickets {
    private const val MAX = 256
    private val random = SecureRandom()
    private val issued = LinkedHashSet<String>()

    /** A new ticket for a suggestion. */
    @Synchronized
    fun issue(): String {
        val bytes = ByteArray(16).also(random::nextBytes)
        val ticket = bytes.joinToString("") { "%02x".format(it) }
        issued += ticket
        while (issued.size > MAX) issued.remove(issued.first())
        return ticket
    }

    /** Takes `ticket`: `true` the first time for a ticket issued in this process. */
    @Synchronized
    fun take(ticket: String?): Boolean = ticket != null && issued.remove(ticket)
}
