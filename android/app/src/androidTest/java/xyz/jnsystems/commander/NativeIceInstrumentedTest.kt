package xyz.jnsystems.commander

import android.os.SystemClock
import android.os.Bundle
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.test.platform.app.InstrumentationRegistry
import java.net.Inet4Address
import org.junit.Assert.*
import org.junit.Test

class NativeIceInstrumentedTest {
    private fun labAddress(): String {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val network = checkNotNull(cm.activeNetwork) { "No active emulator network" }
        val caps = checkNotNull(cm.getNetworkCapabilities(network))
        check(!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
        val link = checkNotNull(cm.getLinkProperties(network))
        return checkNotNull(link.linkAddresses.map { it.address }
            .filterIsInstance<Inet4Address>()
            .firstOrNull { runCatching { RoutePolicy.numeric(it.hostAddress!!) }.isSuccess }
            ?.hostAddress) { "No usable IPv4 on active emulator network" }
    }
    private fun pump(a:NativeIceAgent,b:NativeIceAgent,received:MutableList<ByteArray>) {
        repeat(128) {
            when(val e=a.poll() ?: return) {
                is NativeIceAgent.Event.Candidate -> {
                    if(runCatching { NativeIcePolicy.candidate(e.value) }.isSuccess) b.candidate(e.value)
                }
                NativeIceAgent.Event.Done -> b.remoteDone()
                is NativeIceAgent.Event.Datagram -> received.add(e.value)
                is NativeIceAgent.Event.State -> check(e.value!=5)
            }
        }
    }
    @Test fun nativeDirectExchangeAndClose() {
        val address = labAddress()
        // The CI shell cannot reliably enumerate emulator addresses. Report the
        // test-only bind address through instrumentation, never production logs.
        InstrumentationRegistry.getInstrumentation().sendStatus(0, Bundle().apply {
            putString("ccLabIPv4", address)
        })
        NativeIceAgent(address).use { a ->
            NativeIceAgent(address).use { b ->
                val da=a.description(); val db=b.description()
                a.remoteDescription(db); b.remoteDescription(da)
                a.gather(); b.gather()
                val ra=mutableListOf<ByteArray>(); val rb=mutableListOf<ByteArray>()
                val one=ByteArray(1200){(it%251).toByte()}
                val two=ByteArray(1200){((it+113)%251).toByte()}
                val deadline=SystemClock.elapsedRealtime()+20000
                var sent=false
                while(SystemClock.elapsedRealtime()<deadline) {
                    pump(a,b,ra); pump(b,a,rb)
                    if(!sent && a.state() in 3..4 && b.state() in 3..4) {
                        assertNotNull(a.directPair()); assertNotNull(b.directPair())
                        a.send(one); b.send(two); sent=true
                    }
                    if(ra.size==1 && rb.size==1) break
                    Thread.sleep(20)
                }
                assertTrue("direct exchange timed out (states ${a.state()},${b.state()})",sent)
                assertEquals(1,ra.size); assertEquals(1,rb.size)
                assertArrayEquals(two,ra.single()); assertArrayEquals(one,rb.single())
                a.close(); a.close()
                try { a.state(); fail("Closed handle accepted") } catch (_:IllegalStateException) {}
            }
        }
    }

    @Test fun negotiatedProbeClosesBothNativePeers() {
        val address = labAddress()
        val session = "a".repeat(32)
        val lock = Any()
        val messages = listOf(mutableListOf<IceProbeMessage>(), mutableListOf<IceProbeMessage>())
        fun signal(side: Int) = object : IceProbeSignal {
            override fun publish(session: String, message: IceProbeMessage) = synchronized(lock) {
                check(messages[side].size < 40); messages[side].add(message); Unit
            }
            override fun poll(session: String, offset: Int): List<IceProbeMessage> = synchronized(lock) {
                messages[1-side].drop(offset)
            }
        }
        val workers = java.util.concurrent.Executors.newFixedThreadPool(2)
        try {
            val results = (0..1).map { side ->
                workers.submit<Boolean> { IceDirectProbe.run(NativeIceAgent(address), signal(side), session, {true}, initiator = side == 0) }
            }
            // Await both peers even if one fails, so the first timeout cannot
            // conceal the other peer's actual error. Never log SDP or keys.
            val failures = mutableListOf<String>()
            results.forEachIndexed { side, future ->
                try { assertTrue(future.get(30, java.util.concurrent.TimeUnit.SECONDS)) }
                catch (e: Exception) {
                    val cause = e.cause ?: e
                    failures.add("side=$side ${cause.javaClass.simpleName}: ${cause.message}; " +
                        "location=${cause.stackTrace.firstOrNull()}")
                }
            }
            val transcript = synchronized(lock) { messages.map { stream -> stream.map { it.kind } } }
            assertTrue("Probe outcomes: $failures; message kinds: $transcript", failures.isEmpty())
            synchronized(lock) {
                messages.forEach { stream ->
                    assertEquals("description", stream.first().kind)
                    assertEquals("probe_ready", stream.last().kind)
                    assertEquals(1, stream.count { it.kind == "probe_ready" })
                    assertTrue(stream.any { it.kind == "candidate" })
                }
            }
        } finally {
            workers.shutdownNow()
            assertTrue(workers.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS))
        }
    }

    @Test fun rejectsNonDirectAndMalformedInputs() {
        NativeIcePolicy.description("a=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuv\r\na=ice-options:ice2 trickle\r\n")
        NativeIceAgent().use { a ->
            try { a.send(byteArrayOf(1)); fail("Send before connection") } catch (_:IllegalStateException) {}
            try { a.remoteDescription("a=ice-ufrag:abcd\na=ice-pwd:abcdefgh\na=candidate:1 1 udp 1 10.0.0.1 1234 typ host"); fail("Inline candidate accepted") }
            catch (_:IllegalArgumentException) {}
        }
        for (bad in listOf("a=candidate:1 1 udp 1 10.0.0.2 1234 typ relay",
            "a=candidate:1 1 tcp 1 10.0.0.2 1234 typ host","a=candidate:1 1 udp 1 example.org 1234 typ host",
            "a=candidate:1 1 udp 1 127.0.0.1 1234 typ host",
            "a=candidate:1 1 udp 1 10.0.0.2 0 typ host")) {
            try { NativeIcePolicy.candidate(bad); fail("Invalid candidate accepted") } catch (_:IllegalArgumentException) {}
        }
    }
}
