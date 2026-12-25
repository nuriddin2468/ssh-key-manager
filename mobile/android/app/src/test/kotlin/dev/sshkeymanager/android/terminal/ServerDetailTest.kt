package dev.sshkeymanager.android.terminal

import dev.sshkeymanager.android.MainDispatcherRule
import dev.sshkeymanager.android.core.CarriedHosts
import dev.sshkeymanager.android.core.ServerLogin
import dev.sshkeymanager.android.core.SshHop
import dev.sshkeymanager.android.core.SshKeyMark
import dev.sshkeymanager.android.core.SshNotAvailable
import dev.sshkeymanager.android.core.SshServer
import dev.sshkeymanager.android.core.SshServerKey
import dev.sshkeymanager.android.core.SshServerState
import dev.sshkeymanager.android.terminal.ServerDetailViewModel.User
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class ServerDetailTest {
    @get:Rule val main = MainDispatcherRule()

    private val bastion = SshHop("bastion", "bastion.example.com", 2222u, "ops")
    private val db = SshHop("db", "10.20.0.15", 22u, null)
    private val servers =
        listOf(
            SshServer("db", SshServerState.Available(listOf(bastion, db))),
            SshServer("build", SshServerState.NotAvailable("build", SshNotAvailable.RunsProgram("ProxyCommand", "ssh -W %h:%p bastion"))),
        )
    private val key = SshServerKey("ecdsa-sha2-nistp256", "SHA256:1AknmnB355dvpFBt6YxCSatzX+YzRyCwMqx8rl1TWUw", SshKeyMark.TRUSTED)
    private val hosts = FakeHosts(CarriedHosts("config", "known"))
    private val users = FakeUsers()
    private var login: ServerLogin? = ServerLogin("v1", "db", "deploy", hasPassword = true, hasOtp = false)
    private val asked = mutableListOf<Triple<String, String, UShort>>()
    private var kept = listOf(key)
    private var changes = 0

    private fun model(alias: String) =
        ServerDetailViewModel(
            alias = alias,
            hosts = hosts,
            io = main.dispatcher,
            login = { login },
            users = users,
            onChange = { changes++ },
            servers = { config ->
                assertEquals("config", config)
                servers
            },
            keys = { known, host, port ->
                asked += Triple(known, host, port)
                kept
            },
        )

    @Test
    fun `the keys are the server's own, by the name and port connected to`() {
        val state = model("db").state.value
        assertEquals(servers[0], state.server)
        assertEquals(listOf(key), state.keys)
        // Not the jump host's.
        assertEquals(listOf(Triple("known", "10.20.0.15", 22.toUShort())), asked)
        assertEquals(login, state.login)
    }

    @Test
    fun `the user is the one the terminal signs in as, and says where it comes from`() {
        // No user in the settings: the vault login's.
        assertEquals(User("deploy", User.Source.VAULT), model("db").state.value.user)
        // A name typed on this phone comes first, as the terminal takes it.
        users.names["db"] = "admin"
        assertEquals(User("admin", User.Source.TYPED), model("db").state.value.user)
        // Neither: asked when connecting.
        users.names.clear()
        login = null
        assertEquals(User(null, User.Source.ASKED), model("db").state.value.user)
    }

    @Test
    fun `a user in the settings wins`() {
        val withUser = SshServer("db", SshServerState.Available(listOf(bastion, db.copy(user = "postgres"))))
        users.names["db"] = "admin"
        val state = ServerDetailViewModel.State(loading = false, server = withUser, typedUser = "admin", login = login)
        assertEquals(User("postgres", User.Source.SETTINGS), state.user)
    }

    @Test
    fun `a jump host without a user signs in as the one name the terminal picks`() {
        // The server names its user; the jump host doesn't, so the terminal
        // picks one for it: typed, else the vault entry's, else asked.
        val noUser = bastion.copy(user = null)
        val withUser = db.copy(user = "postgres")
        val server = SshServer("db", SshServerState.Available(listOf(noUser, withUser)))
        val state = ServerDetailViewModel.State(loading = false, server = server, login = login)
        assertEquals(User("postgres", User.Source.SETTINGS), state.user)
        assertEquals(User("deploy", User.Source.VAULT), state.userOf(noUser))
        assertEquals(User("admin", User.Source.TYPED), state.copy(typedUser = "admin").userOf(noUser))
        assertEquals(User(null, User.Source.ASKED), state.copy(login = null).userOf(noUser))
        // One with its own user keeps it.
        assertEquals(User("ops", User.Source.SETTINGS), state.userOf(bastion))
        assertEquals(listOf(noUser, withUser), state.hops)
    }

    @Test
    fun `a server the phone can't connect to has no keys looked up, and keeps its vault login`() {
        val state = model("build").state.value
        assertTrue(state.server?.state is SshServerState.NotAvailable)
        assertEquals(emptyList<SshServerKey>(), state.keys)
        assertTrue(asked.isEmpty())
        assertNull(state.user)
        assertEquals(login, state.login)
    }

    @Test
    fun `forgetting drops the server's own keys, not the jump host's, and makes a sync due`() {
        val model = model("db")
        assertTrue(model.state.value.canForget)
        kept = emptyList()
        model.forgetKeys()
        assertEquals(listOf("10.20.0.15" to 22.toUShort()), hosts.forgotten)
        assertEquals(1, changes)
        assertEquals(emptyList<SshServerKey>(), model.state.value.keys)
        assertFalse(model.state.value.canForget)
        assertFalse(model.state.value.forgetFailed)
    }

    @Test
    fun `keys that couldn't be forgotten stay, and the next try clears the error`() {
        val model = model("db")
        hosts.failForgets = true
        model.forgetKeys()
        assertTrue(model.state.value.forgetFailed)
        assertEquals(listOf(key), model.state.value.keys)
        assertEquals(0, changes)
        hosts.failForgets = false
        model.forgetKeys()
        assertFalse(model.state.value.forgetFailed)
        assertEquals(1, changes)
    }

    @Test
    fun `a revoked key and a certificate authority are not for forgetting`() {
        kept = listOf(key.copy(mark = SshKeyMark.REVOKED), key.copy(mark = SshKeyMark.CERT_AUTHORITY))
        assertFalse(model("db").state.value.canForget)
        // Nor are those of a server the phone can't connect to.
        val build = model("build")
        build.forgetKeys()
        assertTrue(hosts.forgotten.isEmpty())
    }

    @Test
    fun `a server no longer carried says so`() {
        val state = model("gone").state.value
        assertTrue(state.gone)
        assertNull(state.login)
    }

    @Test
    fun `unreadable hosts say so`() {
        val broken =
            object : Hosts {
                override fun read(): CarriedHosts = throw IllegalStateException("damaged")

                override fun addKnownHost(line: String) = false

                override fun forgetServerKeys(host: String, port: UShort) = false

                override fun reset() = Unit
            }
        val model = ServerDetailViewModel("db", broken, main.dispatcher, { login }, users, { servers }, { _, _, _ -> emptyList() })
        assertTrue(model.state.value.unreadable)
    }

    @Test
    fun `a vault login that can't be read leaves the rest`() {
        val model = ServerDetailViewModel("db", hosts, main.dispatcher, { error("locked") }, users, { servers }, { _, _, _ -> listOf(key) })
        assertNull(model.state.value.login)
        assertEquals(listOf(key), model.state.value.keys)
    }

    @Test
    fun `key types read as ssh-keygen names them`() {
        assertEquals("ED25519", keyType("ssh-ed25519"))
        assertEquals("ECDSA", keyType("ecdsa-sha2-nistp384"))
        assertEquals("RSA", keyType("ssh-rsa"))
        assertEquals("ED25519-SK", keyType("sk-ssh-ed25519@openssh.com"))
        assertEquals("ssh-dss", keyType("ssh-dss"))
    }
}
