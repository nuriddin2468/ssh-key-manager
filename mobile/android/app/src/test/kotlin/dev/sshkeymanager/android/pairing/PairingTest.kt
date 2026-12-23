package dev.sshkeymanager.android.pairing

import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import dev.sshkeymanager.android.MainDispatcherRule
import dev.sshkeymanager.android.core.Answer
import dev.sshkeymanager.android.core.Authorization
import dev.sshkeymanager.android.core.CodeKind
import dev.sshkeymanager.android.core.ConversationUi
import dev.sshkeymanager.android.core.CoreException
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.core.Failure
import dev.sshkeymanager.android.core.LocalNetwork
import dev.sshkeymanager.android.core.PairingEnd
import dev.sshkeymanager.android.core.Step
import dev.sshkeymanager.android.device.Networks
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class PairingTest {
    @get:Rule val main = MainDispatcherRule()

    private object Home : Networks {
        override fun current() = listOf(LocalNetwork("192.168.1.40", 24u))

        override fun onLocalNetwork() = true
    }

    /** The core, scripted: what `pair` does with the user's answers, on the IO thread. */
    private class FakePairing(private val script: (ConversationUi) -> PairingEnd) : PairingBridge {
        val read = mutableListOf<Pair<String, List<LocalNetwork>>>()
        @Volatile var cancelled = 0

        override fun read(text: String, networks: List<LocalNetwork>): CheckedCode {
            read += text to networks
            return when (text) {
                "newer" -> throw CoreException.Failed(ErrorCode.UNSUPPORTED, "test")
                "junk" -> throw CoreException.Failed(ErrorCode.INVALID_INPUT, "test")
                else ->
                    object : CheckedCode {
                        override val kind = if (text.startsWith("sshkm:join")) CodeKind.JOIN else CodeKind.ADD
                        override val key = "key of Mac mini"
                    }
            }
        }

        override fun pair(code: CheckedCode, ui: ConversationUi) = script(ui)

        override fun give(code: CheckedCode, ui: ConversationUi) = script(ui)

        override fun cancel() {
            cancelled++
        }
    }

    private fun model(bridge: PairingBridge, onReceived: suspend () -> Unit = {}) =
        main.ending(PairingViewModel(bridge, Home, onReceived, Dispatchers.IO))

    /** Waits in real time: the core's thread is a real one, which the test's virtual clock doesn't wait for. */
    private suspend fun PairingViewModel.reaches(predicate: (PairingState) -> Boolean): PairingState =
        withContext(Dispatchers.Default) { withTimeout(5_000) { uiState.first(predicate) } }

    /** Waits for the user's answer to the code compare, as the core does. */
    private fun ConversationUi.waitForAnswer(): Answer {
        repeat(100) {
            val said = answer(100u)
            if (said != Answer.NOT_YET) return said
        }
        return Answer.NOT_YET
    }

    @Test
    fun `a code that isn't one, or a newer app's, keeps the camera on with why`() =
        runTest(main.dispatcher) {
            val bridge = FakePairing { error("not reached") }
            val model = model(bridge)
            // Nothing is read before the user asks to scan.
            model.onScanned("sshkm:add?v=1")
            assertEquals(PairingState.Intro, model.uiState.value)
            model.scan()
            model.onScanned("junk")
            assertEquals(PairingState.Scanning(WrongCode.NOT_A_CODE), model.uiState.value)
            model.onScanned("newer")
            assertEquals(PairingState.Scanning(WrongCode.NEWER), model.uiState.value)
            // The phone's own networks go with the text, for the core to check.
            assertEquals(Home.current(), bridge.read.last().second)
        }

    @Test
    fun `the code compare, then the vault came`() =
        runTest(main.dispatcher) {
            var answered: Answer? = null
            val bridge =
                FakePairing { ui ->
                    ui.show("MacBook Pro", Step.Compare("482913"))
                    answered = ui.waitForAnswer()
                    ui.show("MacBook Pro", Step.Approving)
                    ui.show("MacBook Pro", Step.Transfer(50uL, 100uL))
                    PairingEnd.Received("MacBook Pro")
                }
            val received = LinkedBlockingQueue<Unit>()
            val model = model(bridge) { received.put(Unit) }
            model.scan()
            model.onScanned("sshkm:add?v=1&…")
            val compare = model.reaches { it is PairingState.Working && it.step is Step.Compare } as PairingState.Working
            assertEquals("MacBook Pro", compare.computer)
            model.codesMatch(true)
            // The vault came: the app reads the vault's state again.
            assertEquals(Unit, received.poll(5, TimeUnit.SECONDS))
            assertEquals(Answer.MATCHES, answered)
            // This screen starts over for next time.
            model.reaches { it == PairingState.Intro }
        }

    @Test
    fun `a used code says so, and the user scans a new one`() =
        runTest(main.dispatcher) {
            val model = model(FakePairing { PairingEnd.Failed(Failure.CODE_CLOSED) })
            model.scan()
            model.onScanned("code")
            assertEquals(PairingState.Failed(Failure.CODE_CLOSED), model.reaches { it is PairingState.Failed })
            model.scan()
            assertEquals(PairingState.Scanning(), model.uiState.value)
        }

    @Test
    fun `cancelling ends the conversation and goes back`() =
        runTest(main.dispatcher) {
            val bridge =
                FakePairing { ui ->
                    ui.show("MacBook Pro", Step.Compare("482913"))
                    if (ui.waitForAnswer() == Answer.CANCEL) PairingEnd.Failed(Failure.CANCELLED) else PairingEnd.Added("x")
                }
            val model = model(bridge)
            model.scan()
            model.onScanned("code")
            model.reaches { it is PairingState.Working && it.step is Step.Compare }
            model.cancel()
            model.reaches { it == PairingState.Intro }
            assertEquals(1, bridge.cancelled)
        }

    @Test
    fun `a phone with the vault already is added on its user's yes`() =
        runTest(main.dispatcher) {
            var allowed: Boolean? = null
            val bridge =
                FakePairing { ui ->
                    allowed = ui.allowAdded("MacBook Pro", "482913")
                    if (allowed == true) PairingEnd.Added("MacBook Pro") else PairingEnd.Failed(Failure.CANCELLED)
                }
            val model = model(bridge)
            model.scan()
            model.onScanned("code")
            assertEquals(PairingState.ConfirmAdded("MacBook Pro", "482913"), model.reaches { it is PairingState.ConfirmAdded })
            model.allowAdded(true)
            assertEquals(PairingState.Added("MacBook Pro"), model.reaches { it is PairingState.Added })
            assertEquals(true, allowed)
        }

    @Test
    fun `every failure has words for the user`() {
        for (reason in Failure.entries) {
            assertTrue(reason.name, failureText(reason) != 0)
            assertTrue(reason.name, dev.sshkeymanager.android.devices.syncFailureText(reason) != 0)
        }
    }

    @Test
    fun `a device key that can't be read now says why, and makes no new one`() =
        runTest(main.dispatcher) {
            val bridge = FakePairing { throw java.security.KeyStoreException("Keystore is busy") }
            val model = model(bridge)
            model.scan()
            model.onScanned("sshkm:add?v=1&…")
            val shown = model.reaches { it is PairingState.KeyUnreadable } as PairingState.KeyUnreadable
            assertEquals("Keystore is busy", shown.cause)
        }

    @Test
    fun `the decoder reads a QR code from a frame's brightness`() {
        val text = "sshkm:add?v=1&k=bW9jay1jb21wdXRlci1rZXktZm9yLXRoZS1wcmV2aWV3&t=bW9jay10b2tlbi1wcmV2aWV3&p=51234&a=192.168.1.24"
        val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, mapOf(EncodeHintType.MARGIN to 4))
        // Four pixels a module, on a frame wider than the code, rows padded as cameras pad them.
        val scale = 4
        val width = matrix.width * scale + 40
        val height = matrix.height * scale + 40
        val stride = width + 16
        val frame = ByteArray(stride * height) { 0xE0.toByte() }
        for (y in 0 until matrix.height * scale) {
            for (x in 0 until matrix.width * scale) {
                if (matrix[x / scale, y / scale]) frame[(y + 20) * stride + x + 20] = 0x10
            }
        }
        assertEquals(text, QrDecoder.decode(frame, stride, width, height))
        // A frame with no code, or one too small for its size, has nothing.
        assertNull(QrDecoder.decode(ByteArray(stride * height) { 0x80.toByte() }, stride, width, height))
        assertNull(QrDecoder.decode(ByteArray(10), stride, width, height))
    }

    private fun giving(bridge: PairingBridge) =
        main.ending(PairingViewModel(bridge, Home, onReceived = {}, io = Dispatchers.IO, giving = true))

    /** Waits for the user's yes to giving, as the core does. */
    private fun ConversationUi.waitForYes(): Authorization {
        repeat(100) {
            val said = authorization(100u)
            if (said !is Authorization.NotYet) return said
        }
        return Authorization.NotYet
    }

    @Test
    fun `each flow takes its own kind of code and says what the other kind is`() =
        runTest(main.dispatcher) {
            val adding = model(FakePairing { error("not reached") })
            adding.scan()
            adding.onScanned("sshkm:join?v=1&…")
            assertEquals(PairingState.Scanning(WrongCode.JOIN_CODE), adding.uiState.value)

            val model = giving(FakePairing { error("not reached") })
            model.scan()
            model.onScanned("sshkm:add?v=1&…")
            assertEquals(PairingState.Scanning(WrongCode.ADD_CODE), model.uiState.value)
        }

    @Test
    fun `giving the vault asks for a yes the core checks, and asks again after a wrong one`() =
        runTest(main.dispatcher) {
            val yeses = LinkedBlockingQueue<Authorization>()
            var handed: ByteArray? = null
            val bridge =
                FakePairing { ui ->
                    ui.show("Mac mini", Step.Compare("482913"))
                    ui.waitForAnswer()
                    ui.show("Mac mini", Step.Authorize(false))
                    yeses.put(ui.waitForYes())
                    // The core found it wrong.
                    ui.show("Mac mini", Step.Authorize(true))
                    // The core copies what it's handed (as UniFFI does), and keeps the array to see it wiped.
                    val yes = ui.waitForYes()
                    yeses.put(if (yes is Authorization.DeviceKey) Authorization.DeviceKey(yes.slotId, yes.key.copyOf()) else yes)
                    handed = (yes as? Authorization.DeviceKey)?.key
                    ui.show("Mac mini", Step.Transfer(50uL, 100uL))
                    PairingEnd.Added("Mac mini")
                }
            val model = giving(bridge)
            model.scan()
            model.onScanned("sshkm:join?v=1&…")
            model.reaches { it is PairingState.Working && it.step is Step.Compare }
            model.codesMatch(true)
            assertEquals(PairingState.Authorize("Mac mini", wrong = false), model.reaches { it is PairingState.Authorize })
            model.giveWithPassword("not it")
            assertEquals(
                Authorization.MasterPassword("not it"),
                withContext(Dispatchers.Default) { yeses.poll(5, TimeUnit.SECONDS) },
            )
            assertEquals(PairingState.Authorize("Mac mini", wrong = true), model.reaches { it is PairingState.Authorize })

            // The fingerprint's key: a copy goes to the core.
            val key = ByteArray(32) { 7 }
            model.giveWithKey("slot", key)
            val given = withContext(Dispatchers.Default) { yeses.poll(5, TimeUnit.SECONDS) } as Authorization.DeviceKey
            assertEquals("slot", given.slotId)
            assertTrue(given.key.all { it == 7.toByte() })
            assertEquals(PairingState.Given("Mac mini", "key of Mac mini"), model.reaches { it is PairingState.Given })
            // The core never asks again after its yes: the key handed over is wiped as the conversation ends.
            assertTrue(handed!!.all { it == 0.toByte() })
            // The caller's own array is the caller's to wipe.
            assertTrue(key.all { it == 7.toByte() })
        }

    @Test
    fun `a fingerprint key left over when the conversation ends is wiped, and a late one is never handed over`() {
        val talk = Conversation(onStep = { _, _ -> }, onAskAdded = { _, _ -> })
        val first = ByteArray(32) { 7 }
        val second = ByteArray(32) { 8 }
        // A double tap: two yeses, of which the core takes one.
        talk.authorize(Authorization.DeviceKey("slot", first))
        talk.authorize(Authorization.DeviceKey("slot", second))
        val taken = talk.authorization(100u) as Authorization.DeviceKey
        assertTrue(taken.key === first)
        talk.end()
        assertTrue(first.all { it == 0.toByte() })
        assertTrue(second.all { it == 0.toByte() })
        // A yes given after the end is wiped at once and never reaches the core.
        val late = ByteArray(32) { 9 }
        talk.authorize(Authorization.DeviceKey("slot", late))
        assertTrue(late.all { it == 0.toByte() })
        assertEquals(Authorization.NotYet, talk.authorization(10u))
    }

    @Test
    fun `a second tap on the yes counts for nothing`() =
        runTest(main.dispatcher) {
            val yeses = LinkedBlockingQueue<Authorization>()
            val bridge =
                FakePairing { ui ->
                    ui.show("Mac mini", Step.Authorize(false))
                    yeses.put(ui.waitForYes())
                    // Whatever else came is still waiting: nothing, after a second tap.
                    yeses.put(ui.authorization(200u))
                    PairingEnd.Added("Mac mini")
                }
            val model = giving(bridge)
            model.scan()
            model.onScanned("sshkm:join?v=1&…")
            model.reaches { it is PairingState.Authorize }
            model.giveWithPassword("the master password")
            model.giveWithPassword("the master password")
            assertEquals(
                Authorization.MasterPassword("the master password"),
                withContext(Dispatchers.Default) { yeses.poll(5, TimeUnit.SECONDS) },
            )
            assertEquals(Authorization.NotYet, withContext(Dispatchers.Default) { yeses.poll(5, TimeUnit.SECONDS) })
            model.reaches { it is PairingState.Given }
        }

    @Test
    fun `not giving it cancels`() =
        runTest(main.dispatcher) {
            var said: Authorization? = null
            val bridge =
                FakePairing { ui ->
                    ui.show("Mac mini", Step.Authorize(false))
                    said = ui.waitForYes()
                    PairingEnd.Failed(Failure.CANCELLED)
                }
            val model = giving(bridge)
            model.scan()
            model.onScanned("sshkm:join?v=1&…")
            model.reaches { it is PairingState.Authorize }
            model.cancel()
            model.reaches { it == PairingState.Intro }
            assertEquals(Authorization.Cancel, said)
        }
}
