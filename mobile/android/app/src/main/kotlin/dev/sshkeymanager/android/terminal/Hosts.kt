package dev.sshkeymanager.android.terminal

import dev.sshkeymanager.android.core.CarriedHosts
import dev.sshkeymanager.android.core.HostStore

/** The host blocks and server keys the phone carries, as the terminal uses them; tests stand in for the core's store. */
interface Hosts {
    fun read(): CarriedHosts

    /** Keeps a server key the user trusted; `false` when it is there already. */
    fun addKnownHost(line: String): Boolean

    /** Forgets the keys trusted for a server, for one that got new ones; `false` when there were none. */
    fun forgetServerKeys(host: String, port: UShort): Boolean

    /** For hosts that can't be read: moves them aside and starts empty; the next sync brings them back. */
    fun reset()
}

/** The core's host store (`noBackupFilesDir/hosts`). */
class CoreHosts(private val store: HostStore) : Hosts {
    override fun read(): CarriedHosts = store.read()

    override fun addKnownHost(line: String): Boolean = store.addKnownHost(line)

    override fun forgetServerKeys(host: String, port: UShort): Boolean = store.forgetServerKeys(host, port)

    override fun reset() = store.reset()
}
