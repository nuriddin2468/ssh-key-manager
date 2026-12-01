package dev.sshkeymanager.android.terminal

import dev.sshkeymanager.android.core.PhoneVault
import dev.sshkeymanager.android.core.SshCallbacks
import dev.sshkeymanager.android.core.SshConnectRequest
import dev.sshkeymanager.android.core.SshShell
import dev.sshkeymanager.android.core.SshShellEvent
import dev.sshkeymanager.android.core.sshOpenShell

/** An open SSH shell, as the terminal uses it; tests stand in for the core's. */
interface Shell {
    /** The next output or the end; one coroutine asks for as long as the shell is open. */
    suspend fun nextEvent(): SshShellEvent

    /** Returns once the bytes went out; in order with [resize]. */
    suspend fun write(data: ByteArray)

    suspend fun resize(columns: Int, rows: Int)

    /** Asks every machine on the way for an answer now; throws when the connection is gone. */
    suspend fun keepalive()

    suspend fun disconnect()

    /** Frees the core's object. */
    fun close()
}

/** Connects and opens a shell; tests stand in for the core. */
fun interface ShellOpener {
    suspend fun open(request: SshConnectRequest, callbacks: SshCallbacks): Shell
}

/**
 * The core's SSH client. The phone's vault goes with every connection: the
 * core answers a server's password and one-time code from the login saved
 * for it, without them crossing into Kotlin, while the vault is unlocked.
 */
class CoreShellOpener(private val vault: PhoneVault?) : ShellOpener {
    override suspend fun open(request: SshConnectRequest, callbacks: SshCallbacks): Shell =
        CoreShell(sshOpenShell(request, callbacks, vault))
}

private class CoreShell(private val shell: SshShell) : Shell {
    override suspend fun nextEvent(): SshShellEvent = shell.nextEvent()

    override suspend fun write(data: ByteArray) = shell.write(data)

    override suspend fun resize(columns: Int, rows: Int) = shell.resize(columns.toUInt(), rows.toUInt())

    override suspend fun keepalive() = shell.keepalive()

    override suspend fun disconnect() = shell.disconnect()

    override fun close() = shell.close()
}
