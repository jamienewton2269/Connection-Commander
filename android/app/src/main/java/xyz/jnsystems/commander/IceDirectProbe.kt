package xyz.jnsystems.commander

import java.io.Closeable
import java.io.IOException
import java.net.URI
import javax.net.ssl.HttpsURLConnection
import org.json.JSONObject

/** Only metadata ICE probe message types; absolutely no payload forwarding. */
internal data class IceProbeMessage(val kind: String, val value: String?) {
    init {
        when (kind) {
            "description" -> NativeIcePolicy.description(requireNotNull(value))
            "candidate" -> NativeIcePolicy.candidate(requireNotNull(value))
            "done", "probe_ready" -> require(value == null)
            else -> throw IllegalArgumentException("Unsupported ICE probe message")
        }
    }
}

internal interface IceProbeSignal {
    fun publish(session: String, message: IceProbeMessage)
    fun poll(session: String, offset: Int): List<IceProbeMessage>
}

internal interface IceProbePeer : Closeable {
    fun description(): String
    fun remoteDescription(value: String)
    fun gather()
    fun candidate(value: String)
    fun remoteDone()
    fun state(): Int
    fun directPair(): Pair<String, String>?
    fun poll(): NativeIceAgent.Event?
}

/** Authenticated HTTPS directory contract. No redirects, no cleartext, no data endpoint. */
internal class IceHttpsSignal(private val credentials: CredentialStore.Credentials) : IceProbeSignal {
    private val base = URI(credentials.origin).also {
        require(it.scheme == "https" && it.host != null && it.userInfo == null &&
            it.query == null && it.fragment == null && it.path.isNullOrEmpty() &&
            (it.port == -1 || it.port in 1..65535))
        require(identity(credentials.identity) && credentials.token.length in 1..512 &&
            credentials.token.all { c -> c in '!'..'~' })
    }
    private fun identity(value: String) = value.matches(Regex("[A-Za-z0-9._-]{1,128}"))
    private fun post(action: String, data: JSONObject): JSONObject {
        require(action in setOf("create", "incoming", "publish", "poll"))
        val request = data.toString().toByteArray(Charsets.UTF_8)
        require(request.size <= 16384)
        val c = base.resolve("/v1/ice/" + action).toURL().openConnection() as HttpsURLConnection
        try {
            c.instanceFollowRedirects = false
            c.connectTimeout = 3000; c.readTimeout = 3000
            c.requestMethod = "POST"; c.doOutput = true
            c.setRequestProperty("Content-Type", "application/json")
            c.setRequestProperty("X-Device-ID", credentials.identity)
            c.setRequestProperty("Authorization", "Bearer " + credentials.token)
            c.setFixedLengthStreamingMode(request.size)
            c.outputStream.use { it.write(request) }
            if (c.responseCode != 200) throw IOException("ICE signalling rejected")
            val raw = c.inputStream.use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(4096)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    require(out.size() + n <= 196608)
                    out.write(buffer, 0, n)
                }
                out.toByteArray()
            }
            return JSONObject(String(raw, Charsets.UTF_8))
        } finally { c.disconnect() }
    }

    /** Only call after explicit user authorization for the selected peer. */
    fun create(target: String): String {
        require(identity(target) && target != credentials.identity)
        return post("create", JSONObject().put("target", target)).getString("session").also(::validateSession)
    }

    /** Return offers from the explicitly selected peer, without accepting any. */
    fun incomingFor(peer: String): List<String> {
        require(identity(peer) && peer != credentials.identity)
        val rows = post("incoming", JSONObject()).getJSONArray("sessions")
        require(rows.length() <= 1024)
        return (0 until rows.length()).map { rows.getJSONObject(it) }
            .filter { it.get("peer") == peer }.map { it.getString("session").also(::validateSession) }
            .distinct()
    }
    override fun publish(session: String, message: IceProbeMessage) {
        validateSession(session)
        val result = post("publish", JSONObject().put("session", session)
            .put("kind", message.kind).put("value", message.value ?: JSONObject.NULL))
        check(result.get("ok") == true) { "ICE signalling rejected" }
    }
    override fun poll(session: String, offset: Int): List<IceProbeMessage> {
        validateSession(session); require(offset in 0..40)
        val rows = post("poll", JSONObject().put("session", session).put("offset", offset)).getJSONArray("messages")
        require(rows.length() <= 40 - offset)
        return (0 until rows.length()).map {
            val row = rows.getJSONObject(it)
            require(row.length() == 2 && row.has("kind") && row.has("value"))
            val v = row.get("value")
            IceProbeMessage(row.get("kind") as String, if (v == JSONObject.NULL) null else v as String)
        }
    }
}

private fun validateSession(session: String) {
    require(session.matches(Regex("[A-Za-z0-9_-]{32}")))
}

/**
 * One-shot, no-traffic direct path test. Owns and always closes the peer,
 * including on timeout, revocation, unsupported messages and network change.
 * The result is an observation, never a reusable endpoint or open socket.
 * A blocking HTTPS call has a 3s connect/read timeout; deadline is checked
 * before and after each call. Invoke off the UI thread.
 */
internal object IceDirectProbe {
    fun run(peer: IceProbePeer, signal: IceProbeSignal, session: String,
            stillAuthorized: () -> Boolean, initiator: Boolean, timeoutMs: Long = 25000,
            now: () -> Long = { System.nanoTime() / 1000000 },
            pause: () -> Unit = { Thread.sleep(100) }): Boolean = peer.use {
        validateSession(session)
        require(timeoutMs in 1..60000)
        val start = now()
        var sent = 0
        var offset = 0
        var localDone = false
        var remoteDone = false
        var localReady = false
        var remoteReady = false
        var remoteDescription = false
        var gatherStarted = false
        var localCandidates = 0
        var remoteCandidates = 0
        fun guard() {
            check(stillAuthorized() && !Thread.currentThread().isInterrupted) { "ICE probe cancelled" }
            check(now() - start < timeoutMs) {
                "ICE probe timed out (state ${runCatching { peer.state() }.getOrDefault(-1)}, " +
                    "candidate counts $localCandidates/$remoteCandidates, done $localDone/$remoteDone, " +
                    "ready $localReady/$remoteReady, sent/received $sent/$offset)"
            }
        }
        fun gather() { guard(); check(!gatherStarted); peer.gather(); gatherStarted = true }
        fun publish(message: IceProbeMessage) {
            guard(); check(sent < 40)
            signal.publish(session, message); sent++
            guard()
        }
        guard()
        publish(IceProbeMessage("description", peer.description()))
        // libjuice assumes controlling when gathering precedes remote SDP,
        // and controlled when remote SDP comes first. Use the session role.
        if (initiator) gather()
        while (true) {
            guard()
            val messages = signal.poll(session, offset)
            guard(); require(messages.size <= 40 - offset)
            for (message in messages) {
                guard()
                when(message.kind) {
                    "description" -> {
                        check(!remoteDescription && !remoteDone)
                        peer.remoteDescription(requireNotNull(message.value))
                        remoteDescription = true
                        if (!initiator) gather()
                    }
                    "candidate" -> {
                        check(remoteDescription && !remoteDone)
                        peer.candidate(requireNotNull(message.value)); remoteCandidates++
                    }
                    "done" -> {
                        check(remoteDescription && !remoteDone)
                        check(remoteCandidates > 0) { "Peer provided no direct candidate" }
                        peer.remoteDone(); remoteDone = true
                    }
                    "probe_ready" -> {
                        check(remoteDone && localDone && !remoteReady)
                        remoteReady = true
                    }
                    else -> error("Unsupported ICE probe message")
                }
                offset++
            }
            for (i in 0 until 128) {
                guard()
                when (val event = peer.poll() ?: break) {
                    is NativeIceAgent.Event.Candidate -> {
                        check(gatherStarted && !localDone)
                        publish(IceProbeMessage("candidate", event.value)); localCandidates++
                    }
                    NativeIceAgent.Event.Done -> {
                        check(gatherStarted && !localDone)
                        check(localCandidates > 0) { "No local direct candidate" }
                        publish(IceProbeMessage("done", null)); localDone = true
                    }
                    is NativeIceAgent.Event.State -> check(event.value != 5) { "No direct route" }
                    is NativeIceAgent.Event.Datagram -> error("Unexpected application data in ICE probe")
                }
            }
            val state = peer.state()
            check(state != 5) { "No direct route" }
            if (localDone && remoteDone && state == 4) {
                val pair = checkNotNull(peer.directPair()) { "No selected direct path" }
                NativeIcePolicy.candidate(pair.first); NativeIcePolicy.candidate(pair.second)
                if (!localReady) {
                    publish(IceProbeMessage("probe_ready", null)); localReady = true
                }
                // A completed ICE peer must remain alive until the other
                // endpoint also reports completion, or it may strand it.
                guard()
                if (remoteReady) return@use true
            }
            guard(); pause()
        }
        @Suppress("UNREACHABLE_CODE")
        false
    }
}
