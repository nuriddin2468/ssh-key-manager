package dev.sshkeymanager.android.devices

import dev.sshkeymanager.android.core.AutoNote
import dev.sshkeymanager.android.core.DeviceWaits
import dev.sshkeymanager.android.core.Failure
import dev.sshkeymanager.android.core.FoundDevice
import dev.sshkeymanager.android.core.FoundService
import dev.sshkeymanager.android.core.LocalNetwork
import dev.sshkeymanager.android.core.MyDevice
import dev.sshkeymanager.android.core.SyncEnd
import dev.sshkeymanager.android.core.SyncUi

/**
 * Made-up devices for looking at My devices without computers to sync with
 * (a debug build with the file `debug-devices`, DebugTools.devices): one in
 * each state a row can show with automatic sync on. Four are on the
 * network; a sync with any of them fails at once, as with a device that
 * left. Nothing is read or written. As in the core, the notes on automatic
 * sync show only while `autoOn`.
 */
class SampleDevices(private val autoOn: () -> Boolean) : SyncBridge, Discovery {
    private class Sample(val key: String, val name: String, val here: Boolean, val waits: DeviceWaits? = null, val auto: AutoNote? = null)

    private val samples =
        listOf(
            Sample("imac", "iMac at home", here = true, waits = DeviceWaits(3u, 0u)),
            Sample("mini", "Mac mini", here = true, auto = AutoNote.Failing(Failure.TIMED_OUT)),
            Sample("air", "MacBook Air", here = true, auto = AutoNote.Learn),
            Sample("thinkpad", "ThinkPad", here = false, auto = AutoNote.Off),
            Sample("office", "Office PC", here = true, auto = AutoNote.Old),
        )

    override fun myDevices(here: List<String>): List<MyDevice> =
        listOf(MyDevice("phone", "Pixel 9", `this` = true, phone = true, lastSync = null, learnedFrom = null)) +
            samples.map { sample ->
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
                )
            }

    override fun presenceName() = "sample-phone"

    override fun recognize(services: List<FoundService>, networks: List<LocalNetwork>) =
        services.map { FoundDevice(it.name, listOf("${it.addresses.first()}:${it.port}")) }

    override fun sync(device: FoundDevice, ui: SyncUi): SyncEnd = SyncEnd.Failed(samples.firstOrNull { it.key == device.key }?.name, Failure.PEER_LEFT)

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

    override fun announce(name: String, port: Int, onResult: (Boolean) -> Unit) = onResult(true)

    override fun withdraw() = Unit
}
