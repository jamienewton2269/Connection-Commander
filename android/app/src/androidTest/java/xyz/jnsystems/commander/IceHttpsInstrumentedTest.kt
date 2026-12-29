package xyz.jnsystems.commander

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException
import java.net.Inet4Address
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.TrustManagerFactory

/** Runs only on the disposable emulator and uses synthetic identities. */
class IceHttpsInstrumentedTest {
    private val origin = "https://127.0.0.1:18443"
    private fun client(id: String, token: String = "fixture-" + id, base: String = origin) =
        IceHttpsSignal(CredentialStore.Credentials(base, id, token))

    private fun <T> withLabTrust(block: () -> T): T {
        val assets = InstrumentationRegistry.getInstrumentation().context.assets
        val ca = assets.open("cc-lab-ca.pem").use {
            CertificateFactory.getInstance("X.509").generateCertificate(it)
        }
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("disposable-lab-ca", ca)
        }
        val tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tm.init(store)
        val tls = SSLContext.getInstance("TLS").apply { init(null, tm.trustManagers, null) }
        val previous = HttpsURLConnection.getDefaultSSLSocketFactory()
        // Scoped to this instrumentation process, not a system trust change.
        // Hostname verification is never replaced.
        HttpsURLConnection.setDefaultSSLSocketFactory(tls.socketFactory)
        try { return block() }
        finally { HttpsURLConnection.setDefaultSSLSocketFactory(previous) }
    }

    private fun address(): String {
        val cm = InstrumentationRegistry.getInstrumentation().targetContext
            .getSystemService(ConnectivityManager::class.java)
        val network = checkNotNull(cm.activeNetwork)
        check(!checkNotNull(cm.getNetworkCapabilities(network)).hasTransport(NetworkCapabilities.TRANSPORT_VPN))
        return checkNotNull(cm.getLinkProperties(network)).linkAddresses.map { it.address }
            .filterIsInstance<Inet4Address>().first {
                runCatching { RoutePolicy.numeric(it.hostAddress!!) }.isSuccess
            }.hostAddress!!
    }

    private fun rejected(block: () -> Unit) {
        try { block(); fail("Directory accepted unauthorized request") }
        catch (e: IOException) { assertEquals("ICE signalling rejected", e.message) }
    }

    @Test fun untrustedCertificateRejected() {
        try { client("lab-a").create("lab-b"); fail("Untrusted certificate accepted") }
        catch (_: SSLHandshakeException) {}
    }

    @Test fun incorrectHostnameRejected() = withLabTrust {
        try {
            client("lab-a", base = "https://localhost:18443").create("lab-b")
            fail("Wrong TLS hostname accepted")
        } catch (_: SSLPeerUnverifiedException) {
        } catch (_: SSLHandshakeException) {}
        Unit
    }

    @Test fun authenticatedDirectoryAndNativeProbe() = withLabTrust {
        val a = client("lab-a")
        val b = client("lab-b")
        val c = client("lab-c")
        rejected { client("lab-a", "wrong-synthetic-token").create("lab-b") }
        rejected { a.create("lab-c") }
        val session = a.create("lab-b")
        assertTrue(b.incomingFor("lab-a").contains(session))
        assertFalse(b.incomingFor("lab-c").contains(session))
        rejected { c.poll(session, 0) }
        rejected { a.publish(session, IceProbeMessage("probe_ready", null)) }
        val ip = address()
        val workers = Executors.newFixedThreadPool(2)
        try {
            val futures = listOf(a,b).mapIndexed { index, signal ->
                workers.submit<Boolean> {
                    IceDirectProbe.run(NativeIceAgent(ip), signal, session, {true}, initiator = index == 0)
                }
            }
            futures.forEach { assertTrue(it.get(35, TimeUnit.SECONDS)) }
            for (signal in listOf(a,b)) {
                val kinds = signal.poll(session,0).map { it.kind }
                assertEquals("description", kinds.first())
                assertEquals("probe_ready", kinds.last())
                assertEquals(1, kinds.count { it == "probe_ready" })
                assertTrue(kinds.contains("candidate"))
            }
        } finally {
            workers.shutdownNow()
            assertTrue(workers.awaitTermination(5, TimeUnit.SECONDS))
        }
        Unit
    }
}
