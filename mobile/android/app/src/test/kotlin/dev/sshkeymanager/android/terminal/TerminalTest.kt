package dev.sshkeymanager.android.terminal

import dev.sshkeymanager.android.MainDispatcherRule
import dev.sshkeymanager.android.biometric.PromptException
import dev.sshkeymanager.android.core.CarriedHosts
import dev.sshkeymanager.android.core.SshCallbackException
import dev.sshkeymanager.android.core.SshCallbacks
import dev.sshkeymanager.android.core.SshConnectRequest
import dev.sshkeymanager.android.core.SshException
import dev.sshkeymanager.android.core.SshHop
import dev.sshkeymanager.android.core.SshServer
import dev.sshkeymanager.android.core.SshServerState
import dev.sshkeymanager.android.core.SshShellEvent
import dev.sshkeymanager.android.core.SshSignRequest
import dev.sshkeymanager.android.core.SshUnknownHost
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/** A shell the test drives: what it gets, what it sends. */
class FakeShell : Shell {
    val events = Channel<SshShellEvent>(Channel.UNLIMITED)
    val sent = mutableListOf<String>()
    var writeGate: CompletableDeferred<Unit>? = null
    var answersKeepalive = true
    var closed = false

    override suspend fun nextEvent(): SshShellEvent = events.receive()

    override suspend fun write(data: ByteArray) {
        writeGate?.await()
        sent += String(data)
    }

    override suspend fun resize(columns: Int, rows: Int) {
        sent += "size ${columns}x$rows"
    }

    override suspend fun keepalive() {
        if (!answersKeepalive) awaitCancellation()
    }

    override suspend fun disconnect() {
        events.trySend(SshShellEvent.Closed(null, null, true))
    }

    override fun close() {
        closed = true
    }

    fun output(text: String) = events.trySend(SshShellEvent.Output(text.toByteArray()))
}

class FakeClipboard : TerminalClipboard {
    var copied: String? = null
    var clip: String? = null

    override fun copy(text: String) {
        copied = text
    }

    override fun text(): String? = clip
}

class FakeHosts(var carried: CarriedHosts = CarriedHosts("Host box\n  User alice\n", "")) : Hosts {
    val added = mutableListOf<String>()
    var failAdds = false

    override fun read(): CarriedHosts = carried

    override fun addKnownHost(line: String): Boolean {
        check(!failAdds) { "the store failed" }
        return added.add(line)
    }

    val forgotten = mutableListOf<Pair<String, UShort>>()
    var failForgets = false

    override fun forgetServerKeys(host: String, port: UShort): Boolean {
        check(!failForgets) { "the store failed" }
        return forgotten.add(host to port)
    }

    var resets = 0

    override fun reset() {
        resets++
        carried = CarriedHosts("", "")
    }
}

/** A software P-256 key, made on first use, as Keystore's would be. */
class FakeKeys(var available: Boolean = true, var invalidated: Boolean = false) : PhoneKeys {
    var pair: KeyPair? = null

    override fun state(): PhoneKeyState =
        when {
            invalidated -> PhoneKeyState.Invalidated
            !available -> PhoneKeyState.NoScreenLock
            pair == null -> PhoneKeyState.NotMade
            else -> PhoneKeyState.Ready("ecdsa-sha2-nistp256 AAAA phone", "SHA256:phone")
        }

    override fun create(): PhoneKeyState {
        if (available && pair == null) pair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        return state()
    }

    override fun signature(): Signature = Signature.getInstance("SHA256withECDSA").apply { initSign(pair!!.private) }

    override fun delete() {
        pair = null
    }
}

class FakeUsers : UserNames {
    val names = mutableMapOf<String, String>()

    override fun get(alias: String): String? = names[alias]

    override fun set(alias: String, user: String) {
        names[alias] = user
    }

    override fun forget(alias: String) {
        names.remove(alias)
    }
}

/** Opens what `next` makes of each connection, remembering the requests. */
class FakeOpener : ShellOpener {
    val requests = mutableListOf<SshConnectRequest>()
    var next: suspend (SshCallbacks) -> Shell = { FakeShell() }

    override suspend fun open(request: SshConnectRequest, callbacks: SshCallbacks): Shell {
        requests += request
        return next(callbacks)
    }
}

@OptIn(ExperimentalCoroutinesApi::class)
class TerminalTabTest {
    private fun TestScope.tab(scope: CoroutineScope = backgroundScope) =
        TerminalTab(1, "box", scope, UnconfinedTestDispatcher(testScheduler), FakeClipboard())

    private fun TerminalTab.screen(): String = session.emulator.screen.transcriptText

    @Test
    fun outputReachesTheScreenAndInputGoesOutInOrder() =
        runTest(UnconfinedTestDispatcher()) {
            val shell = FakeShell()
            val tab = tab()
            tab.connect { _, _ -> shell }
            assertEquals(TerminalTab.State.Open, tab.state.value)
            shell.output("hello from box\r\n")
            assertTrue(tab.screen(), tab.screen().contains("hello from box"))

            // Typing waits for each write; a size goes in its place in the queue.
            val gate = CompletableDeferred<Unit>()
            shell.writeGate = gate
            val typed = "ls".toByteArray()
            tab.session.write(typed, 0, typed.size)
            tab.resize(100, 30)
            tab.session.write("\r")
            assertEquals(listOf("size 80x24"), shell.sent)
            gate.complete(Unit)
            assertEquals(listOf("size 80x24", "ls", "size 100x30", "\r"), shell.sent)
        }

    @Test
    fun typedBytesAreWipedOnceSent() =
        runTest(UnconfinedTestDispatcher()) {
            val shell = FakeShell()
            val tab = tab()
            tab.connect { _, _ -> shell }
            val typed = "sudo-password".toByteArray()
            tab.write(typed)
            assertEquals("sudo-password", shell.sent.last())
            assertArrayEquals(ByteArray(typed.size), typed)
        }

    @Test
    fun theSizeMeasuredWhileConnectingGoesOutOnceOpen() =
        runTest(UnconfinedTestDispatcher()) {
            val tab = tab()
            tab.resize(54, 20)
            val shell = FakeShell()
            var opened: Pair<Int, Int>? = null
            tab.connect { columns, rows ->
                opened = columns to rows
                shell
            }
            assertEquals(54 to 20, opened)
            assertEquals(listOf("size 54x20"), shell.sent)
        }

    @Test
    fun theEndIsToldApart() =
        runTest(UnconfinedTestDispatcher()) {
            val shell = FakeShell()
            val tab = tab()
            tab.connect { _, _ -> shell }
            shell.events.trySend(SshShellEvent.Closed(0u, null, false))
            assertEquals(TerminalTab.State.Ended(0, null), tab.state.value)
            assertTrue(shell.closed)
            assertFalse(tab.session.isRunning)

            val lost = FakeShell()
            tab.connect { _, _ -> lost }
            assertEquals(TerminalTab.State.Open, tab.state.value)
            lost.events.trySend(SshShellEvent.Closed(null, null, true))
            assertEquals(TerminalTab.State.Lost, tab.state.value)

            // The user's own disconnect, which the core reports as a lost connection.
            val mine = FakeShell()
            tab.connect { _, _ -> mine }
            tab.disconnect()
            assertEquals(TerminalTab.State.Disconnected, tab.state.value)

            val refused = SshException.Refused("box", "10.0.0.1", 22u)
            tab.connect { _, _ -> throw refused }
            assertEquals(TerminalTab.State.Failed(refused), tab.state.value)
        }

    @Test
    fun aConnectionThatDoesntAnswerAfterANetworkChangeIsLost() =
        runTest(UnconfinedTestDispatcher()) {
            val shell = FakeShell()
            val tab = tab()
            tab.connect { _, _ -> shell }
            tab.checkAlive()
            assertEquals(TerminalTab.State.Open, tab.state.value)

            shell.answersKeepalive = false
            val check = backgroundScope.async { tab.checkAlive() }
            advanceTimeBy(TerminalTab.KEEPALIVE_WAIT_MS + 1)
            check.await()
            assertEquals(TerminalTab.State.Lost, tab.state.value)
        }

    @Test
    fun aNewConnectionIsNotUndoneByTheOneItReplaced() =
        runTest(UnconfinedTestDispatcher()) {
            val tab = tab()
            val first = CompletableDeferred<Shell>()
            tab.connect { _, _ -> first.await() }
            assertEquals(TerminalTab.State.Connecting, tab.state.value)
            val second = FakeShell()
            tab.connect { _, _ -> second }
            assertEquals(TerminalTab.State.Open, tab.state.value)
            assertTrue(tab.session.isRunning)
            tab.write("still here".toByteArray())
            assertEquals("still here", second.sent.last())
        }

    @Test
    fun aServersQueryIsAnsweredWithoutTheUser() =
        runTest(UnconfinedTestDispatcher()) {
            // The emulator answers "where is the cursor?" itself: through the
            // tab's write, which counts nothing as use (the view counts keys).
            val shell = FakeShell()
            val tab = tab()
            tab.connect { _, _ -> shell }
            shell.output("\u001b[6n")
            assertTrue(shell.sent.toString(), Regex("\u001b\\[\\d+;\\d+R").matches(shell.sent.last()))
        }

    @Test
    fun aReconnectOpensAtTheSizeTheScreenHasNow() =
        runTest(UnconfinedTestDispatcher()) {
            val tab = tab()
            tab.connect { _, _ -> FakeShell().also { it.events.trySend(SshShellEvent.Closed(0u, null, false)) } }
            assertFalse(tab.session.isRunning)
            // The view measured it again while nothing was connected.
            tab.session.updateSize(100, 30, 1, 1)
            var opened: Pair<Int, Int>? = null
            tab.connect { columns, rows ->
                opened = columns to rows
                FakeShell()
            }
            assertEquals(100 to 30, opened)
        }

    @Test
    fun aReconnectLeavesTheFullScreenProgramsModes() =
        runTest(UnconfinedTestDispatcher()) {
            val shell = FakeShell()
            val tab = tab()
            tab.connect { _, _ -> shell }
            shell.output("before\r\n\u001b[?1049h\u001b[?1000h\u001b[?2004h")
            val emulator = tab.session.emulator
            assertTrue(emulator.isAlternateBufferActive)
            assertTrue(emulator.isMouseTrackingActive)
            shell.events.trySend(SshShellEvent.Closed(null, null, true))

            tab.connect { _, _ -> FakeShell() }
            assertFalse(emulator.isAlternateBufferActive)
            assertFalse(emulator.isMouseTrackingActive)
            assertTrue(tab.screen(), tab.screen().contains("before"))
        }

    @Test
    fun aServerSetsTheClipboardOnlyWhileOnScreen() =
        runTest(UnconfinedTestDispatcher()) {
            val clipboard = FakeClipboard()
            val tab = TerminalTab(1, "box", backgroundScope, UnconfinedTestDispatcher(testScheduler), clipboard)
            tab.connect { _, _ -> FakeShell() }
            tab.session.onServerCopyTextToClipboard("from the server")
            assertNull(clipboard.copied)
            tab.onScreen = { true }
            tab.session.onServerCopyTextToClipboard("from the server")
            assertEquals("from the server", clipboard.copied)
        }

    @Test
    fun aShellOpenedAsItsConnectionIsCancelledIsClosed() =
        runTest(StandardTestDispatcher()) {
            // The test's own scope: advanceUntilIdle doesn't wait for background work, and the closed tab ends its own.
            val tab = TerminalTab(1, "box", this, StandardTestDispatcher(testScheduler), FakeClipboard())
            val shell = FakeShell()
            tab.connect { _, _ ->
                // The user closed the session just as the core returned.
                tab.close()
                shell
            }
            advanceUntilIdle()
            assertTrue(shell.closed)
            assertEquals(TerminalTab.State.Cancelled, tab.state.value)
        }

    @Test
    fun copyAndPasteGoThroughTheClipboard() =
        runTest(UnconfinedTestDispatcher()) {
            val clipboard = FakeClipboard()
            val shell = FakeShell()
            val tab = TerminalTab(1, "box", backgroundScope, UnconfinedTestDispatcher(testScheduler), clipboard)
            tab.connect { _, _ -> shell }
            clipboard.clip = "echo pasted"
            tab.session.onPasteTextFromClipboard()
            assertEquals("echo pasted", shell.sent.last())
            tab.session.onCopyTextToClipboard("from the screen")
            assertEquals("from the screen", clipboard.copied)
        }
}

@OptIn(ExperimentalCoroutinesApi::class)
class TerminalSessionsTest {
    private val hop = SshHop("box", "box.example.com", 22u, "alice")

    private class Setup(
        val sessions: TerminalSessions,
        val hosts: FakeHosts,
        val keys: FakeKeys,
        val opener: FakeOpener,
        val users: FakeUsers,
    )

    private fun TestScope.setup(
        hops: List<SshHop> = listOf(hop),
        vaultUser: String? = null,
        keys: FakeKeys = FakeKeys(),
        onUse: () -> Unit = {},
    ): Setup {
        val hosts = FakeHosts()
        val opener = FakeOpener()
        val users = FakeUsers()
        val sessions =
            TerminalSessions(
                scope = backgroundScope,
                io = UnconfinedTestDispatcher(testScheduler),
                hosts = hosts,
                keys = keys,
                opener = opener,
                vaultUser = { vaultUser },
                users = users,
                clipboard = FakeClipboard(),
                route = { _, _ -> hops },
                onUse = onUse,
            )
        return Setup(sessions, hosts, keys, opener, users)
    }

    @Test
    fun aConnectionCarriesTheHostsAndThePhonesKey() =
        runTest(UnconfinedTestDispatcher()) {
            val s = setup()
            val tab = s.sessions.open("box")!!
            assertEquals(TerminalTab.State.Open, tab.state.value)
            val request = s.opener.requests.single()
            assertEquals("box", request.destination)
            assertEquals(s.hosts.carried.config, request.hostsConfig)
            assertEquals("ecdsa-sha2-nistp256 AAAA phone", request.publicKey)
            assertNull(request.defaultUser)
            assertEquals(TerminalSessions.KEEPALIVE_SECONDS, request.keepaliveSeconds)
            assertEquals(listOf(tab), s.sessions.live.value)
        }

    @Test
    fun withoutAScreenLockItSignsInWithoutTheKey() =
        runTest(UnconfinedTestDispatcher()) {
            val s = setup(keys = FakeKeys(available = false))
            s.sessions.open("box")
            assertNull(s.opener.requests.single().publicKey)
        }

    @Test
    fun aServerWithoutAUserGetsTheVaultsThenTheRememberedThenTheTypedOne() =
        runTest(UnconfinedTestDispatcher()) {
            val noUser = listOf(hop.copy(user = null))
            assertEquals("deploy", setup(noUser, vaultUser = "deploy").let { s -> s.sessions.open("box"); s.opener.requests.single().defaultUser })

            val s = setup(noUser)
            val tab = s.sessions.open("box")!!
            assertTrue(tab.userChangeable)
            val question = s.sessions.questions.all.value.single() as Question.UserName
            assertEquals("box", question.alias)
            question.answer.complete(" bob ")
            assertEquals(TerminalTab.State.Open, tab.state.value)
            assertEquals("bob", s.opener.requests.single().defaultUser)
            assertEquals("bob", s.users.get("box"))

            // Remembered for this server.
            s.sessions.open("box")
            assertEquals("bob", s.opener.requests.last().defaultUser)
            assertTrue(s.sessions.questions.all.value.isEmpty())

            // No answer: not connected.
            val other = setup(noUser)
            val cancelled = other.sessions.open("box")!!
            (other.sessions.questions.all.value.single() as Question.UserName).answer.complete(null)
            assertEquals(TerminalTab.State.Cancelled, cancelled.state.value)
        }

    @Test
    fun aTypedUserNameIsKeptOnlyOnceItSignedInAndCanBeChanged() =
        runTest(UnconfinedTestDispatcher()) {
            val s = setup(listOf(hop.copy(user = null)), vaultUser = "deploy")
            // The vault's name was refused; the user tries another, with a typo.
            s.opener.next = { throw SshException.AuthFailed("box", "deploi", emptyList()) }
            val tab = s.sessions.open("box")!!
            assertTrue((tab.state.value as TerminalTab.State.Failed).error is SshException.AuthFailed)
            s.sessions.changeUser(tab)
            (s.sessions.questions.all.value.single() as Question.UserName).answer.complete("deploi")
            assertEquals("deploi", s.opener.requests.last().defaultUser)
            assertNull("a refused name isn't kept", s.users.get("box"))

            // Again, right this time: kept, and ahead of the vault's.
            s.opener.next = { FakeShell() }
            s.sessions.changeUser(tab)
            (s.sessions.questions.all.value.single() as Question.UserName).answer.complete("ops")
            assertEquals(TerminalTab.State.Open, tab.state.value)
            assertEquals("ops", s.users.get("box"))
            s.sessions.open("box")
            assertEquals("ops", s.opener.requests.last().defaultUser)
        }

    @Test
    fun anInvalidatedKeyIsSaidSoUntilThereIsANewOne() =
        runTest(UnconfinedTestDispatcher()) {
            val keys = FakeKeys(invalidated = true)
            val s = setup(keys = keys)
            val tab = s.sessions.open("box")!!
            assertNull(s.opener.requests.single().publicKey)
            assertTrue(tab.keyInvalidated)
            // A new key made on the key's screen; then Retry.
            keys.invalidated = false
            s.sessions.reconnect(tab)
            assertFalse(tab.keyInvalidated)
            assertEquals("ecdsa-sha2-nistp256 AAAA phone", s.opener.requests.last().publicKey)
        }

    @Test
    fun onlyTypingCountsAsUseNotWhatTheServerSends() =
        runTest(UnconfinedTestDispatcher()) {
            var uses = 0
            val s = setup(onUse = { uses++ })
            val shell = FakeShell()
            s.opener.next = { shell }
            val tab = s.sessions.open("box")!!
            // The server asks where the cursor is, and what the terminal is;
            // the emulator answers both through the tab.
            shell.output("\u001b[6n\u001b[c")
            assertEquals(2, shell.sent.count { it.startsWith("\u001b[") })
            assertEquals(0, uses)
            // What the view reports the user typed does.
            tab.typed()
            assertEquals(1, uses)
        }

    @Test
    fun aTrustedKeyNotKeptIsSaidSoWhenTheTerminalIsNextShown() =
        runTest(UnconfinedTestDispatcher()) {
            val s = setup()
            s.hosts.failAdds = true
            s.opener.next = { callbacks ->
                callbacks.hostKeyTrusted("box.example.com ssh-ed25519 AAAA")
                FakeShell()
            }
            // No screen shows it meanwhile: the notice waits.
            val tab = s.sessions.open("box")!!
            assertEquals(TerminalTab.State.Open, tab.state.value)
            assertEquals(TerminalTab.Notice.KEY_NOT_KEPT, tab.notice.value)
            tab.noticeShown()
            assertNull(tab.notice.value)
        }

    @Test
    fun aNewServerKeyIsAskedAboutAndKeptOnYes() =
        runTest(UnconfinedTestDispatcher()) {
            val s = setup()
            val host = SshUnknownHost("box", "box.example.com", 22u, "ssh-ed25519", "SHA256:abc", emptyList())
            s.opener.next = { callbacks ->
                if (!callbacks.unknownHost(host)) throw SshException.UnknownHostDeclined("box")
                callbacks.hostKeyTrusted("box.example.com ssh-ed25519 AAAA")
                FakeShell()
            }
            val yes = s.sessions.open("box")!!
            val question = s.sessions.questions.all.value.single() as Question.UnknownHost
            assertEquals("SHA256:abc", question.host.fingerprint)
            question.answer.complete(true)
            assertEquals(TerminalTab.State.Open, yes.state.value)
            assertEquals(listOf("box.example.com ssh-ed25519 AAAA"), s.hosts.added)

            val no = s.sessions.open("box")!!
            (s.sessions.questions.all.value.single() as Question.UnknownHost).answer.complete(false)
            assertTrue((no.state.value as TerminalTab.State.Failed).error is SshException.UnknownHostDeclined)
            assertEquals(1, s.hosts.added.size)
        }

    @Test
    fun thePhonesKeySignsOnlyOnceTheUserConfirms() =
        runTest(UnconfinedTestDispatcher()) {
            val s = setup()
            val data = "session id and request".toByteArray()
            var signature: ByteArray? = null
            s.opener.next = { callbacks ->
                signature = callbacks.sign(SshSignRequest("box", "alice", data))
                FakeShell()
            }
            val tab = s.sessions.open("box")!!
            val question = s.sessions.questions.all.value.single() as Question.ConfirmKey
            assertEquals("alice", question.user)
            assertNull(signature)
            question.answer.complete(question.signature)
            assertEquals(TerminalTab.State.Open, tab.state.value)
            val verify = Signature.getInstance("SHA256withECDSA").apply { initVerify(s.keys.pair!!.public) }
            verify.update(data)
            assertTrue(verify.verify(signature))
        }

    @Test
    fun dismissingTheKeyPromptCancelsTheConnection() =
        runTest(UnconfinedTestDispatcher()) {
            val s = setup()
            var thrown: Throwable? = null
            s.opener.next = { callbacks ->
                try {
                    callbacks.sign(SshSignRequest("box", "alice", byteArrayOf(1)))
                } catch (error: SshCallbackException) {
                    thrown = error
                    throw SshException.Cancelled()
                }
                FakeShell()
            }
            s.sessions.open("box")
            val question = s.sessions.questions.all.value.single() as Question.ConfirmKey
            question.answer.completeExceptionally(PromptException(PromptException.Reason.CANCELLED))
            assertTrue(thrown is SshCallbackException.Cancelled)
        }

    @Test
    fun closingASessionTakesBackItsQuestionsAndEndsIt() =
        runTest(UnconfinedTestDispatcher()) {
            val s = setup()
            val host = SshUnknownHost("box", "box.example.com", 22u, "ssh-ed25519", "SHA256:abc", emptyList())
            s.opener.next = { callbacks ->
                if (!callbacks.unknownHost(host)) throw SshException.UnknownHostDeclined("box")
                FakeShell()
            }
            val tab = s.sessions.open("box")!!
            assertEquals(1, s.sessions.questions.all.value.size)
            s.sessions.close(tab)
            assertTrue(s.sessions.questions.all.value.isEmpty())
            assertTrue(s.sessions.tabs.value.isEmpty())
            assertTrue(s.sessions.live.value.isEmpty())
        }

    @Test
    fun atMostEightSessions() =
        runTest(UnconfinedTestDispatcher()) {
            val s = setup()
            repeat(TerminalSessions.MAX_SESSIONS) { assertTrue(s.sessions.open("box") != null) }
            assertFalse(s.sessions.canOpen)
            assertNull(s.sessions.open("box"))
        }
}

class ExtraKeysTest {
    @Test
    fun ctrlAndAltHoldForOneKey() {
        val keys = ModifierKeys()
        keys.ctrl = true
        assertTrue(keys.takeCtrl())
        assertFalse(keys.takeCtrl())
        assertFalse(keys.takeAlt())
        keys.alt = true
        assertTrue(keys.takeAlt())
        assertFalse(keys.alt)
    }
}

class ServersViewModelTest {
    @get:Rule val main = MainDispatcherRule()

    @Test
    fun theCarriedHostsBecomeTheList() {
        val servers = listOf(SshServer("box", SshServerState.Available(emptyList())))
        val hosts = FakeHosts()
        var asked: String? = null
        val viewModel =
            ServersViewModel(hosts, main.dispatcher) { config ->
                asked = config
                servers
            }
        assertEquals(hosts.carried.config, asked)
        assertEquals(ServersViewModel.State(loading = false, servers = servers), viewModel.state.value)
    }

    @Test
    fun unreadableHostsSaySoAndResetStartsAgainEmpty() {
        var damaged = true
        val hosts =
            object : Hosts {
                override fun read(): CarriedHosts = if (damaged) throw IllegalStateException("damaged") else CarriedHosts("", "")

                override fun addKnownHost(line: String) = false

                override fun forgetServerKeys(host: String, port: UShort) = false

                override fun reset() {
                    damaged = false
                }
            }
        val viewModel = ServersViewModel(hosts, main.dispatcher) { emptyList() }
        assertTrue(viewModel.state.value.unreadable)
        viewModel.reset()
        assertEquals(ServersViewModel.State(loading = false), viewModel.state.value)
    }
}
