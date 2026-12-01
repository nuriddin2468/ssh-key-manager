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
    private val waiting = MutableStateFlow<String?>(null)
    val computer: StateFlow<String?> = waiting.asStateFlow()

    fun expect(computer: String) {
        waiting.value = computer
    }

    fun done() {
        waiting.value = null
    }
}
