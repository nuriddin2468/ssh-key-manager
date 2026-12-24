package dev.sshkeymanager.android.update

import dev.sshkeymanager.android.core.AppUpdate
import java.io.File
import java.io.IOException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

private const val PACKAGE = "dev.sshkeymanager.android"
private val CERT = "aa".repeat(32)
private val OTHER_CERT = "bb".repeat(32)
private val APK = "the new version's APK".toByteArray()
private val APK_SHA = sha256Hex(APK)

fun offered(
    version: String = "0.12.0",
    code: UInt = 12_000u,
    sha: String = APK_SHA,
    size: Long = APK.size.toLong(),
    cert: String = CERT,
) = AppUpdate(
    version = version,
    versionCode = code,
    apkUrl = "${UpdateSource.RELEASE.apkPrefix}v$version/ssh-key-manager-android-$version.apk",
    apkSize = size.toULong(),
    apkSha256 = sha,
    certificateSha256 = cert,
    releases = emptyList(),
)

class FakePrefs : UpdatePrefs {
    override var autoCheck = true
    override var lastCheck = 0L
    override var laterVersion: String? = null
    override var autoInstall = false
    override var autoInstallAnswered = false
    override var leftToUser: String? = null
    override var notifiedVersion: String? = null
    override var updatedFrom = 0L
}

/** The jobs planned now. */
class FakeJobs : UpdateJobs {
    var daily = false
    var install: Long? = null

    override fun daily(on: Boolean) {
        daily = on
    }

    override fun install(size: Long) {
        install = size
    }

    override fun cancelInstall() {
        install = null
    }
}

class FakeNotices : UpdateNotices {
    var allowed = true
    val told = mutableListOf<String>()
    var cleared = 0

    override fun available(version: String): Boolean {
        if (allowed) told += version
        return allowed
    }

    override fun clear() {
        cleared++
    }
}

/** Serves [apk] for every APK and [manifest] (or its failure) for the manifest. */
class FakeNet(var apk: ByteArray = APK) : UpdateNet {
    var manifestFails = false
    var apkFails = false
    var onApk: () -> Unit = {}
    var manifests = 0
    var downloaded: File? = null

    override fun manifest(source: UpdateSource): ByteArray {
        manifests++
        if (manifestFails) throw IOException("offline")
        return "{}".toByteArray()
    }

    override fun apk(url: String, source: UpdateSource, size: Long, file: File, progress: (Float) -> Unit): String {
        if (apkFails) throw IOException("offline")
        onApk()
        file.writeBytes(apk)
        downloaded = file
        progress(1f)
        return sha256Hex(apk)
    }
}

class FakeSystem(
    var installedApp: ApkFacts = ApkFacts(PACKAGE, 11_000, listOf(CERT)),
    var archived: ApkFacts? = ApkFacts(PACKAGE, 12_000, listOf(CERT)),
) : UpdateSystem {
    var allowed = true
    val installs = mutableListOf<File>()
    var existedWhenInstalled = false

    /** Android's answer, given at once. */
    var answer: (() -> Unit)? = null
    override var canInstallItself = true

    override fun installed() = installedApp

    override fun archive(file: File) = archived

    override fun canInstall() = allowed

    override fun install(file: File, update: AppUpdate) {
        existedWhenInstalled = file.exists()
        installs += file
        answer?.invoke()
    }

    var abandoned = 0

    override fun abandon() {
        abandoned++
    }
}

@OptIn(ExperimentalCoroutinesApi::class)
class UpdaterTest {
    @get:Rule val temp = TemporaryFolder()

    private val dispatcher = UnconfinedTestDispatcher()
    private val prefs = FakePrefs()
    private val net = FakeNet()
    private val system = FakeSystem()
    private var now = 10 * Updater.DAY_MILLIS
    private var answer: AppUpdate? = offered()
    private val folder by lazy { File(temp.root, "update") }
    private val kept by lazy { File(temp.root, "latest-android.json") }
    private val jobs = FakeJobs()
    private val notices = FakeNotices()
    private var inUse = false
    private var onScreen = false
    private val scope = TestScope(dispatcher)

    private val updater by lazy { newProcess() }

    /** The app started again: what is on disk stays. */
    private fun newProcess() =
        Updater(
            source = UpdateSource.RELEASE,
            reader = { _, _, installed, _ -> answer?.takeIf { it.versionCode.toLong() > installed } },
            net = net,
            system = system,
            prefs = prefs,
            folder = folder,
            kept = kept,
            jobs = jobs,
            notices = notices,
            inUse = { inUse },
            onScreen = { onScreen },
            language = { "en" },
            clock = { now },
            scope = scope,
            io = dispatcher,
        )

    @Test
    fun checksOnceADayWhileOn() {
        updater.onForeground()
        assertEquals(1, net.manifests)
        assertEquals(now, prefs.lastCheck)
        now += Updater.DAY_MILLIS - 1
        updater.onForeground()
        assertEquals(1, net.manifests)
        now += 1
        updater.onForeground()
        assertEquals(2, net.manifests)
    }

    @Test
    fun checksAgainWhenTheClockWentBack() {
        prefs.lastCheck = now + 1000
        updater.onForeground()
        assertEquals(1, net.manifests)
    }

    @Test
    fun doesNotCheckByItselfWhenOff() {
        prefs.autoCheck = false
        updater.onForeground()
        assertEquals(0, net.manifests)
        // "Check now" still does.
        updater.check()
        assertEquals(1, net.manifests)
    }

    @Test
    fun offersANewerVersion() {
        updater.check()
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        assertTrue(updater.choices.value.bannerFor(offered()))
    }

    @Test
    fun upToDateWhenNothingIsNewer() {
        answer = null
        updater.check()
        assertEquals(UpdateState.UpToDate, updater.state.value)
    }

    @Test
    fun aFailedCheckSaysSo() {
        net.manifestFails = true
        updater.check()
        assertEquals(UpdateState.Failed(null, Problem.CHECK), updater.state.value)
    }

    @Test
    fun laterHidesTheBannerForThatVersionOnly() {
        updater.check()
        updater.later(offered())
        assertFalse(updater.choices.value.bannerFor(offered()))
        assertTrue(updater.choices.value.bannerFor(offered(version = "0.12.1", code = 12_001u)))
    }

    @Test
    fun installsACheckedUpdateAndDeletesTheFile() {
        updater.update(offered())
        assertEquals(UpdateState.Installing(offered()), updater.state.value)
        assertEquals(1, system.installs.size)
        assertTrue(system.existedWhenInstalled)
        assertFalse(folder.exists())
    }

    @Test
    fun refusesAnotherChecksum() {
        net.apk = "something else".toByteArray()
        updater.update(offered(size = net.apk.size.toLong()))
        assertRefused(Refusal.CHECKSUM)
    }

    @Test
    fun refusesAnotherSize() {
        updater.update(offered(size = APK.size + 1L))
        assertRefused(Refusal.CHECKSUM)
    }

    @Test
    fun refusesAnotherSigningCertificate() {
        system.archived = ApkFacts(PACKAGE, 12_000, listOf(OTHER_CERT))
        updater.update(offered())
        assertRefused(Refusal.CERTIFICATE)
    }

    @Test
    fun refusesAManifestNamingAnotherCertificate() {
        updater.update(offered(cert = OTHER_CERT))
        assertRefused(Refusal.CERTIFICATE)
    }

    @Test
    fun refusesAnOlderOrSameVersion() {
        system.installedApp = ApkFacts(PACKAGE, 12_000, listOf(CERT))
        updater.update(offered())
        assertRefused(Refusal.VERSION)
    }

    @Test
    fun refusesWhatAndroidCannotRead() {
        system.archived = null
        updater.update(offered())
        assertRefused(Refusal.NOT_AN_APK)
    }

    @Test
    fun androidsAnswers() {
        updater.update(offered())
        updater.onInstallStatus(InstallStatus.Cancelled)
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        updater.update(offered())
        updater.onInstallStatus(InstallStatus.Failed)
        assertEquals(UpdateState.Failed(offered(), Problem.INSTALL), updater.state.value)
        updater.dismissFailure()
        assertEquals(UpdateState.Available(offered()), updater.state.value)
    }

    @Test
    fun cancellingAnInstallWhoseQuestionWasLeft() {
        // Handed to Android, whose question the user left (Home, recents):
        // no answer comes.
        updater.update(offered())
        updater.cancelInstall()
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        assertEquals(1, system.abandoned)
        // The answer abandoning brings changes nothing.
        updater.onInstallStatus(InstallStatus.Cancelled)
        updater.onInstallStatus(InstallStatus.Failed)
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        // Update works again, and so does "Check now".
        updater.update(offered())
        assertEquals(UpdateState.Installing(offered()), updater.state.value)
        assertEquals(2, system.installs.size)
        updater.cancelInstall()
        updater.check()
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        assertEquals(now, prefs.lastCheck)
    }

    @Test
    fun cancelInstallOnlyWhileInstalling() {
        updater.check()
        updater.cancelInstall()
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        assertEquals(0, system.abandoned)
    }

    @Test
    fun ignoresAnswersWhenNotInstalling() {
        updater.check()
        updater.onInstallStatus(InstallStatus.Failed)
        assertEquals(UpdateState.Available(offered()), updater.state.value)
    }

    @Test
    fun anOfferOutlivesTheProcess() {
        updater.check()
        val next = newProcess()
        now += 1
        next.onForeground()
        assertEquals(UpdateState.Available(offered()), next.state.value)
        assertEquals(1, net.manifests)
        // Once it's installed, it isn't offered again.
        system.installedApp = ApkFacts(PACKAGE, 12_000, listOf(CERT))
        val updated = newProcess()
        updated.onForeground()
        assertEquals(UpdateState.UpToDate, updated.state.value)
    }

    @Test
    fun anOfferStaysWhenALaterCheckFails() {
        updater.check()
        net.manifestFails = true
        now += Updater.DAY_MILLIS
        updater.onForeground()
        assertEquals(2, net.manifests)
        assertEquals(UpdateState.Available(offered()), updater.state.value)
    }

    @Test
    fun theDailyJobIsPlannedWhileChecksAreOn() {
        updater.onForeground()
        assertTrue(jobs.daily)
        updater.setAutoCheck(false)
        assertFalse(jobs.daily)
        assertEquals(1, net.manifests)
        now += Updater.DAY_MILLIS
        daily()
        assertEquals(1, net.manifests)
        updater.setAutoCheck(true)
        assertTrue(jobs.daily)
    }

    @Test
    fun theDailyJobChecksAtMostOnceADayAndTellsOfAVersionOnce() {
        daily()
        now += Updater.DAY_MILLIS / 2
        daily()
        assertEquals(1, net.manifests)
        now += Updater.DAY_MILLIS / 2
        daily()
        assertEquals(2, net.manifests)
        assertEquals(listOf("0.12.0"), notices.told)
        answer = offered(version = "0.12.1", code = 12_001u)
        now += Updater.DAY_MILLIS
        daily()
        assertEquals(listOf("0.12.0", "0.12.1"), notices.told)
    }

    @Test
    fun noNotificationOnScreenOrAfterLater() {
        onScreen = true
        daily()
        assertTrue(notices.told.isEmpty())
        onScreen = false
        updater.later(offered())
        daily()
        assertTrue(notices.told.isEmpty())
    }

    @Test
    fun aNotificationTheUserDoesNotAllowIsTriedAgain() {
        notices.allowed = false
        daily()
        notices.allowed = true
        daily()
        assertEquals(listOf("0.12.0"), notices.told)
    }

    @Test
    fun updatingAutomaticallyIsOffAndOfferedOnce() {
        updater.onForeground()
        assertTrue(updater.choices.value.offersAutoInstall)
        assertNull(jobs.install)
        updater.setAutoInstall(false)
        assertFalse(updater.choices.value.offersAutoInstall)
        assertFalse(newProcess().choices.value.offersAutoInstall)
        assertNull(jobs.install)
    }

    @Test
    fun beforeAndroid12NothingInstallsItself() {
        system.canInstallItself = false
        prefs.autoInstall = true
        updater.onForeground()
        assertFalse(updater.choices.value.offersAutoInstall)
        assertNull(jobs.install)
        assertTrue(updater.choices.value.bannerFor(offered()))
    }

    @Test
    fun turnedOnItPlansTheInstallAndTheBannerGoes() {
        updater.onForeground()
        updater.setAutoInstall(true)
        assertEquals(APK.size.toLong(), jobs.install)
        assertFalse(updater.choices.value.bannerFor(offered()))
        updater.setAutoInstall(false)
        assertNull(jobs.install)
        assertTrue(updater.choices.value.bannerFor(offered()))
    }

    @Test
    fun withoutThePermissionTheUserIsStillAsked() {
        system.allowed = false
        prefs.autoInstall = true
        daily()
        assertNull(jobs.install)
        assertEquals(listOf("0.12.0"), notices.told)
        assertEquals(false, byItself())
        assertTrue(system.installs.isEmpty())
        // Allowed in Android's settings meanwhile.
        system.allowed = true
        updater.onForeground()
        assertEquals(APK.size.toLong(), jobs.install)
    }

    @Test
    fun installsByItself() {
        prefs.autoInstall = true
        daily()
        assertTrue(notices.told.isEmpty())
        system.answer = { updater.onInstallStatus(InstallStatus.Done) }
        assertEquals(false, byItself())
        assertEquals(1, system.installs.size)
        assertFalse(folder.exists())
        assertEquals(11_000L, prefs.updatedFrom)
        assertNull(prefs.leftToUser)
    }

    @Test
    fun aNewProcessInstallsWhatTheLastOneFound() {
        prefs.autoInstall = true
        daily()
        val next = newProcess()
        system.answer = { next.onInstallStatus(InstallStatus.Done) }
        assertEquals(false, byItself(next))
        assertEquals(1, net.manifests)
        assertEquals(1, system.installs.size)
    }

    @Test
    fun waitsWhileTheAppIsInUse() {
        prefs.autoInstall = true
        daily()
        inUse = true
        assertEquals(true, byItself())
        assertNull(net.downloaded)
        // Opened during the download: nothing is handed to Android.
        inUse = false
        net.onApk = { inUse = true }
        assertEquals(true, byItself())
        assertTrue(system.installs.isEmpty())
        assertFalse(folder.exists())
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        assertNull(prefs.leftToUser)
    }

    @Test
    fun aFailedDownloadIsTriedAgainWithoutAMessage() {
        prefs.autoInstall = true
        daily()
        net.apkFails = true
        assertEquals(true, byItself())
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        assertNull(prefs.leftToUser)
    }

    @Test
    fun whatAndroidAsksAboutIsLeftToTheUser() {
        prefs.autoInstall = true
        daily()
        system.answer = { updater.onInstallStatus(InstallStatus.Failed) }
        assertEquals(false, byItself())
        assertLeftToUser()
        // Not tried by itself again, until the switch is turned on anew.
        assertEquals(false, byItself())
        assertEquals(1, system.installs.size)
        updater.setAutoInstall(true)
        assertEquals(APK.size.toLong(), jobs.install)
    }

    @Test
    fun noAnswerFromAndroidLeavesItToTheUser() {
        prefs.autoInstall = true
        daily()
        var again: Boolean? = null
        updater.installByItself { again = it }
        assertNull(again)
        assertEquals(UpdateState.Installing(offered()), updater.state.value)
        scope.testScheduler.advanceTimeBy(Updater.ANSWER_MILLIS + 1)
        assertEquals(false, again)
        assertEquals(1, system.abandoned)
        assertLeftToUser()
    }

    @Test
    fun aRefusedApkIsLeftToTheUserAndNotInstalled() {
        prefs.autoInstall = true
        daily()
        system.archived = ApkFacts(PACKAGE, 12_000, listOf(OTHER_CERT))
        assertEquals(false, byItself())
        assertTrue(system.installs.isEmpty())
        assertLeftToUser()
        updater.update(offered())
        assertRefused(Refusal.CERTIFICATE)
    }

    @Test
    fun aStoppedJobInstallsNothing() {
        prefs.autoInstall = true
        daily()
        var again: Boolean? = null
        // The Wi-Fi goes during the download.
        net.onApk = { scope.coroutineContext.cancelChildren() }
        updater.installByItself { again = it }
        assertNull(again)
        assertTrue(system.installs.isEmpty())
        assertFalse(folder.exists())
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        // While Android has the APK: the app stays usable.
        net.onApk = {}
        val job = updater.installByItself { again = it }
        assertEquals(1, system.installs.size)
        job.cancel()
        assertNull(again)
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        updater.update(offered())
        updater.onInstallStatus(InstallStatus.Cancelled)
        assertEquals(UpdateState.Available(offered()), updater.state.value)
    }

    @Test
    fun theNotesShowOnceAfterAnUpdate() {
        updater.check()
        updater.update(offered())
        assertEquals(11_000L, prefs.updatedFrom)
        system.installedApp = ApkFacts(PACKAGE, 12_000, listOf(CERT))
        val next = newProcess()
        next.onForeground()
        assertEquals(offered(), next.updated.value)
        next.dismissUpdated()
        assertNull(next.updated.value)
        val later = newProcess()
        later.onForeground()
        assertNull(later.updated.value)
    }

    @Test
    fun anUpdateThatDidNotHappenShowsNoNotes() {
        updater.check()
        updater.update(offered())
        updater.onInstallStatus(InstallStatus.Cancelled)
        val next = newProcess()
        next.onForeground()
        assertNull(next.updated.value)
        assertEquals(0L, prefs.updatedFrom)
        assertEquals(UpdateState.Available(offered()), next.state.value)
    }

    private fun daily() {
        var finished = false
        updater.daily { finished = true }
        assertTrue(finished)
    }

    /** What the job said: whether to try again. */
    private fun byItself(updater: Updater = this.updater): Boolean? {
        var again: Boolean? = null
        updater.installByItself { again = it }
        return again
    }

    private fun assertLeftToUser() {
        assertEquals("0.12.0", prefs.leftToUser)
        assertEquals(UpdateState.Available(offered()), updater.state.value)
        assertTrue(updater.choices.value.bannerFor(offered()))
        assertEquals(listOf("0.12.0"), notices.told)
    }

    private fun assertRefused(refusal: Refusal) {
        val state = updater.state.value as UpdateState.Failed
        assertEquals(Problem.REFUSED, state.problem)
        assertEquals(refusal, state.refusal)
        assertTrue(system.installs.isEmpty())
        assertFalse(folder.exists())
    }
}

class RefusalTest {
    private val installed = ApkFacts(PACKAGE, 11_000, listOf(CERT))
    private val good = ApkFacts(PACKAGE, 12_000, listOf(CERT))

    @Test
    fun acceptsTheOfferedUpdate() = assertNull(refusal(offered(), APK_SHA, good, installed))

    @Test
    fun refusals() {
        assertEquals(Refusal.CHECKSUM, refusal(offered(), "00".repeat(32), good, installed))
        assertEquals(Refusal.NOT_AN_APK, refusal(offered(), APK_SHA, null, installed))
        assertEquals(Refusal.OTHER_APP, refusal(offered(), APK_SHA, good.copy(packageName = "com.example"), installed))
        // Not the version the manifest offered.
        assertEquals(Refusal.VERSION, refusal(offered(), APK_SHA, good.copy(versionCode = 12_001), installed))
        // The same as installed, or older.
        assertEquals(Refusal.VERSION, refusal(offered(), APK_SHA, good, installed.copy(versionCode = 12_000)))
        assertEquals(Refusal.CERTIFICATE, refusal(offered(), APK_SHA, good.copy(signers = listOf(OTHER_CERT)), installed))
        assertEquals(Refusal.CERTIFICATE, refusal(offered(), APK_SHA, good.copy(signers = listOf(CERT, OTHER_CERT)), installed))
        assertEquals(Refusal.CERTIFICATE, refusal(offered(), APK_SHA, good.copy(signers = emptyList()), installed))
        assertEquals(Refusal.CERTIFICATE, refusal(offered(cert = OTHER_CERT), APK_SHA, good, installed))
        // An installed app with several signers (or none) is never updated this way.
        assertEquals(Refusal.CERTIFICATE, refusal(offered(), APK_SHA, good, installed.copy(signers = listOf(CERT, CERT))))
        assertEquals(Refusal.CERTIFICATE, refusal(offered(), APK_SHA, good, installed.copy(signers = emptyList())))
    }
}
