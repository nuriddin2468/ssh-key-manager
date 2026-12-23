package dev.sshkeymanager.android.devices

import dev.sshkeymanager.android.core.Authorization
import dev.sshkeymanager.android.core.AutoNote
import dev.sshkeymanager.android.core.CoreException
import dev.sshkeymanager.android.core.DeviceKnown
import dev.sshkeymanager.android.core.DeviceWaits
import dev.sshkeymanager.android.core.ErrorCode
import dev.sshkeymanager.android.core.Failure
import dev.sshkeymanager.android.core.FoundDevice
import dev.sshkeymanager.android.core.FoundService
import dev.sshkeymanager.android.core.KeyNote
import dev.sshkeymanager.android.core.LocalNetwork
import dev.sshkeymanager.android.core.LossAnswer
import dev.sshkeymanager.android.core.LossQuestion
import dev.sshkeymanager.android.core.MyDevice
import dev.sshkeymanager.android.core.SyncEnd
import dev.sshkeymanager.android.core.SyncUi

/**
 * Made-up devices for looking at My devices without computers to sync with
 * (a debug build with the file `debug-devices`, DebugTools.devices): one in
 * each state a row can show with automatic sync on. Four are on the
 * network; a sync with any of them fails at once, as with a device that
 * left, except one with "iMac at home", which ends on a question about a
 * lost device; the master password "wrong" doesn't confirm it. Nothing is
 * read or written. As in the core, the notes on automatic sync show only
 * while `autoOn`.
 */
class SampleDevices(private val autoOn: () -> Boolean) : SyncBridge, Discovery {
    private class Sample(
        val key: String,
        val name: String,
        val here: Boolean,
        val waits: DeviceWaits? = null,
        val auto: AutoNote? = null,
        val keyNote: KeyNote? = null,
        val throughLost: Boolean = false,
    )

    private val samples =
        listOf(
            Sample("imac", "iMac at home", here = true, waits = DeviceWaits(3u, 0u)),
            Sample("mini", "Mac mini", here = true, auto = AutoNote.Failing(Failure.TIMED_OUT), keyNote = KeyNote.BEHIND),
            Sample("air", "MacBook Air", here = true, auto = AutoNote.Learn, keyNote = KeyNote.RECOVERY),
            Sample("thinkpad", "ThinkPad", here = false, auto = AutoNote.Off, throughLost = true),
            Sample("office", "Office PC", here = true, auto = AutoNote.Old, keyNote = KeyNote.OLD),
        )

    private val mine = mutableSetOf<String>()

    private val lost = mutableSetOf<String>()

    private var questions =
        listOf(
            LossQuestion(
                device = DeviceKnown("air", "MacBook Air", null, false, "2026-10-02T08:00:00Z", "Mac mini", false),
                by = DeviceKnown("imac", "iMac at home", "DESKTOP-4F2A", false, "2026-11-14T18:20:00Z", null, false),
            ),
        )

    override fun myDevices(here: List<String>): List<MyDevice> =
        listOf(MyDevice("phone", "Pixel 9", `this` = true, phone = true, lastSync = null, learnedFrom = null)) +
            samples.filter { it.key !in lost }.map { sample ->
                MyDevice(
                    key = sample.key,
                    name = sample.name,
                    `this` = false,
                    phone = false,
                    lastSync = "2026-12-14T09:30:00Z",
                    learnedFrom = null,
                    waits = sample.waits,
                    // As the core: a failure only while the device is here.
                    auto = sample.auto?.takeIf { autoOn() && (it !is AutoNote.Failing || sample.key in here) },
                    throughLost = sample.throughLost && sample.key !in mine,
                    keyNote = sample.keyNote,
                )
            }

    override fun presenceNames() = listOf("sample-phone")

    override fun recognize(services: List<FoundService>, networks: List<LocalNetwork>) =
        services.map { FoundDevice(it.name, listOf("${it.addresses.first()}:${it.port}")) }

    override fun sync(device: FoundDevice, ui: SyncUi): SyncEnd =
        SyncEnd.Failed(
            samples.firstOrNull { it.key == device.key }?.name,
            if (questions.any { it.by.key == device.key }) Failure.LOSS_ASKED else Failure.PEER_LEFT,
        )

    override fun lossQuestions() = questions

    override fun answerLoss(device: String, by: String, answer: LossAnswer, yes: Authorization?) {
        if (yes == Authorization.MasterPassword("wrong")) throw CoreException.Failed(ErrorCode.WRONG_PASSPHRASE, "wrong")
        when (answer) {
            LossAnswer.DEVICE -> lost += device
            LossAnswer.BY -> lost += by
            LossAnswer.NEITHER -> {}
        }
        questions = emptyList()
    }

    override fun isMine(device: String) {
        mine += device
    }

    override fun listen(networks: List<LocalNetwork>, ui: SyncUi) = 4000

    override fun stopListening() = Unit

    override fun cancel() = Unit

    override fun syncValue(item: String, field: String, theirs: Boolean) = ""

    override fun rename(name: String) = name

    override fun retireOld() = Unit

    override fun publishKey() = Unit

    override fun start(onChange: (List<FoundService>) -> Unit, onDenied: () -> Unit) =
        onChange(
            samples.filter { it.here }.mapIndexed { index, sample ->
                FoundService(sample.key, listOf("192.168.1.${20 + index}"), 5000u, "2")
            },
        )

    override fun stop() = Unit

    override fun announce(names: List<String>, port: Int, onResult: (Boolean) -> Unit) = onResult(true)

    override fun withdraw() = Unit
}
