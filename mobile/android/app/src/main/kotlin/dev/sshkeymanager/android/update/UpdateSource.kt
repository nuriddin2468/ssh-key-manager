package dev.sshkeymanager.android.update

import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL

/**
 * Where the update check reads the newest version, and the only places it
 * downloads from. A release build uses [RELEASE] alone: the manifest GitHub
 * serves for the latest release, and APKs under that repository's release
 * downloads, through GitHub's own redirects to its file hosts, over HTTPS.
 * The APK's integrity doesn't rest on the host it comes from (Updater checks
 * its SHA-256 and signer), so a redirect may go to any of GitHub's content
 * hosts, as GitHub has moved release files between them before; every
 * download starts on github.com. Debug builds may point at a test server
 * instead (DebugTools).
 */
data class UpdateSource(
    /** `latest-android.json`. */
    val manifestUrl: String,
    /** What every APK's URL starts with (the manifest is checked against it). */
    val apkPrefix: String,
    /**
     * Hosts a download may be redirected to, besides the one it started on;
     * `*.example.com` stands for every host under example.com.
     */
    val redirectHosts: Set<String>,
    /** Plain HTTP, for a debug build's test server only. */
    val plainHttp: Boolean = false,
) {
    companion object {
        private const val REPOSITORY = "https://github.com/nuriddin2468/ssh-key-manager"

        val RELEASE =
            UpdateSource(
                manifestUrl = "$REPOSITORY/releases/latest/download/latest-android.json",
                apkPrefix = "$REPOSITORY/releases/download/",
                // GitHub answers a release download with a redirect to one of
                // its content hosts, which serves the file.
                redirectHosts = setOf("github.com", "*.githubusercontent.com"),
            )

        /** The most `latest-android.json` may weigh (as the core's MANIFEST_MAX_BYTES). */
        const val MANIFEST_MAX_BYTES = 256L * 1024
    }
}

/**
 * What the update check calls itself to the servers it asks: the app and its
 * version, and nothing about the phone (Android's own would name its model).
 */
fun userAgent(version: String?): String = "SSHKeyManager-Android/" + (version?.filter { it.isDigit() || it == '.' }?.ifEmpty { null } ?: "0")

/** A download was refused or failed; never anything secret in it. */
class DownloadException(message: String) : IOException(message)

/**
 * Reads [url] from [source], following at most [MAX_REDIRECTS] redirects,
 * each to an allowed host, and gives the body to [read] with its declared
 * length (-1 if none). Fails past [maxBytes]. Every request says it comes
 * from [userAgent].
 */
fun <T> download(
    url: String,
    source: UpdateSource,
    maxBytes: Long,
    userAgent: String,
    read: (body: InputStream, length: Long) -> T,
): T {
    var current = url
    val first = URI(url).host
    repeat(MAX_REDIRECTS + 1) {
        if (!allowed(current, source, first)) throw DownloadException("not an allowed address: ${hostOf(current)}")
        val connection = URL(current).openConnection() as HttpURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.connectTimeout = TIMEOUT_MILLIS
            connection.readTimeout = TIMEOUT_MILLIS
            connection.useCaches = false
            connection.setRequestProperty("Accept", "application/octet-stream, application/json")
            connection.setRequestProperty("User-Agent", userAgent)
            when (val code = connection.responseCode) {
                in 300..399 -> {
                    val location = connection.getHeaderField("Location") ?: throw DownloadException("a redirect without a location")
                    current = URI(current).resolve(location).toString()
                }
                200 -> {
                    val length = connection.contentLengthLong
                    if (length > maxBytes) throw DownloadException("$length bytes, more than $maxBytes")
                    return connection.inputStream.use { body -> read(LimitedStream(body, maxBytes), length) }
                }
                else -> throw DownloadException("HTTP $code")
            }
        } finally {
            connection.disconnect()
        }
    }
    throw DownloadException("too many redirects")
}

/**
 * Whether the update check may connect to [url]: HTTPS (or HTTP for a debug
 * build's test server) without user info, on the host the download started
 * on or one it may be redirected to.
 */
fun allowed(url: String, source: UpdateSource, startHost: String?): Boolean {
    val uri = runCatching { URI(url) }.getOrNull() ?: return false
    val scheme = uri.scheme?.lowercase()
    val host = uri.host?.lowercase() ?: return false
    if (scheme != "https" && !(source.plainHttp && scheme == "http")) return false
    if (uri.rawUserInfo != null) return false
    return host == startHost?.lowercase() ||
        source.redirectHosts.any { allowedHost ->
            if (allowedHost.startsWith("*.")) host.endsWith(allowedHost.substring(1)) else host == allowedHost
        }
}

private fun hostOf(url: String) = runCatching { URI(url).host }.getOrNull() ?: "?"

/** A body that fails, rather than goes on, past [limit] bytes. */
private class LimitedStream(private val body: InputStream, private val limit: Long) : InputStream() {
    private var count = 0L

    override fun read(): Int {
        val byte = body.read()
        if (byte >= 0 && ++count > limit) throw DownloadException("more than $limit bytes")
        return byte
    }

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        val read = body.read(buffer, offset, length)
        if (read > 0) {
            count += read
            if (count > limit) throw DownloadException("more than $limit bytes")
        }
        return read
    }

    override fun close() = body.close()
}

private const val MAX_REDIRECTS = 5
private const val TIMEOUT_MILLIS = 30_000
