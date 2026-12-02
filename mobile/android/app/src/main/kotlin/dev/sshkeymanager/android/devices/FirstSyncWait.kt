package dev.sshkeymanager.android.devices

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * The new computer this phone just gave its vault to, which syncs with the
 * phone next to bring its hosts and server keys: while it is set, My devices
 * says so and keeps the phone reachable (see [DevicesViewModel]).
 */
class FirstSyncWait {
    /** The computer waited for: its device key, which tells it from others, and its name, to show. */
    data class Computer(val key: String, val name: String)

    private val waiting = MutableStateFlow<Computer?>(null)
    val computer: StateFlow<Computer?> = waiting.asStateFlow()

    fun expect(key: String, name: String) {
        waiting.value = Computer(key, name)
    }

    fun done() {
        waiting.value = null
    }
}
