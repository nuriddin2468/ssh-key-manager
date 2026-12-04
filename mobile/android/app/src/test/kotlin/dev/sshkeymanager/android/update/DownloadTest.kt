package dev.sshkeymanager.android.update

import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class AllowedTest {
    private val release = UpdateSource.RELEASE

    @Test
    fun releaseDownloadsOverHttpsOnGitHubOnly() {
        val apk = "https://github.com/nuriddin2468/ssh-key-manager/releases/download/v0.12.0/a.apk"
        assertTrue(allowed(apk, release, "github.com"))
        // GitHub's redirects to its release file hosts.
        assertTrue(allowed("https://release-assets.githubusercontent.com/x?sig=1", release, "github.com"))
        assertTrue(allowed("https://objects.githubusercontent.com/x", release, "github.com"))
        assertFalse(allowed("https://example.com/a.apk", release, "github.com"))
        assertFalse(allowed("https://github.com.example.com/a.apk", release, "github.com"))
        assertFalse(allowed("https://raw.githubusercontent.com/a.apk", release, "github.com"))
        assertFalse(allowed(apk.replace("https:", "http:"), release, "github.com"))
        assertFalse(allowed("https://user:pass@github.com/a.apk", release, "github.com"))
        assertFalse(allowed("file:///sdcard/a.apk", release, "github.com"))
        assertFalse(allowed("not a url", release, "github.com"))
    }

    @Test
    fun plainHttpOnlyForADebugTestServer() {
        val debug = UpdateSource("http://10.0.2.2:8000/latest-android.json", "http://10.0.2.2:8000/", emptySet(), plainHttp = true)
        assertTrue(allowed("http://10.0.2.2:8000/v0.12.0/a.apk", debug, "10.0.2.2"))
        assertFalse(allowed("http://example.com/a.apk", debug, "10.0.2.2"))
    }

    @Test
    fun apkOnlyUnderTheReleasePrefix() {
        assertThrows(DownloadException::class.java) {
            HttpUpdateNet.apk("https://github.com/someone/else/releases/download/v1/a.apk", release, 10, kotlin.io.path.createTempFile().toFile()) {}
        }
    }
}

/** [download] against a local server: redirects, hosts, limits. */
class DownloadTest {
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    private val base get() = "http://127.0.0.1:${server.address.port}"
    private val source get() = UpdateSource("$base/latest-android.json", "$base/", emptySet(), plainHttp = true)
    private val body = ByteArray(2000) { it.toByte() }

    init {
        server.createContext("/file") { exchange ->
            exchange.sendResponseHeaders(200, body.size.toLong())
            exchange.responseBody.use { it.write(body) }
        }
        server.createContext("/chunked") { exchange ->
            // No length: the limit is found while reading.
            exchange.sendResponseHeaders(200, 0)
            exchange.responseBody.use { it.write(body) }
        }
        server.createContext("/to-file") { exchange ->
            exchange.responseHeaders.add("Location", "/file")
            exchange.sendResponseHeaders(302, -1)
            exchange.close()
        }
        server.createContext("/elsewhere") { exchange ->
            exchange.responseHeaders.add("Location", "http://example.com/file")
            exchange.sendResponseHeaders(302, -1)
            exchange.close()
        }
        server.createContext("/loop") { exchange ->
            exchange.responseHeaders.add("Location", "/loop")
            exchange.sendResponseHeaders(302, -1)
            exchange.close()
        }
        server.createContext("/missing") { exchange ->
            exchange.sendResponseHeaders(404, -1)
            exchange.close()
        }
        server.start()
    }

    @After fun stop() = server.stop(0)

    private fun read(path: String, max: Long = 10_000) = download("$base$path", source, max) { stream, _ -> stream.readBytes() }

    @Test
    fun readsAndFollowsRedirectsOnTheSameHost() {
        assertArrayEquals(body, read("/file"))
        assertArrayEquals(body, read("/to-file"))
    }

    @Test
    fun refusesARedirectToAnotherHost() {
        val failure = assertThrows(DownloadException::class.java) { read("/elsewhere") }
        assertTrue(failure.message!!.contains("example.com"))
    }

    @Test
    fun stopsAfterFiveRedirects() {
        val failure = assertThrows(DownloadException::class.java) { read("/loop") }
        assertEquals("too many redirects", failure.message)
    }

    @Test
    fun refusesMoreThanTheLimit() {
        assertThrows(DownloadException::class.java) { read("/file", max = 1000) }
        assertThrows(DownloadException::class.java) { read("/chunked", max = 1000) }
        assertArrayEquals(body, read("/chunked", max = 2000))
    }

    @Test
    fun anHttpErrorFails() {
        assertThrows(DownloadException::class.java) { read("/missing") }
    }
}
