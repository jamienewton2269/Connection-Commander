package xyz.jnsystems.commander

import java.net.InetAddress
import org.junit.Test
import org.junit.Assert.*
class RoutePolicyTest {
    @Test fun numericAndEndpoint() {
        assertEquals("[fd00::2]:8022",RoutePolicy.endpoint("fd00::2",8022))
        assertEquals("10.10.1.44:5650",RoutePolicy.endpoint("10.10.1.44",5650))
        for (s in listOf("localhost","127.0.0.1","::1","0.0.0.0","fe80::1","224.0.0.1","10.0.0.01","10.0.0.1;cmd","fd00::2%eth0","255.255.255.255","240.1.2.3","0.1.2.3","::192.0.2.1")) {
            try { RoutePolicy.numeric(s); fail("Accepted invalid endpoint") } catch (_: Exception) { }
        }
    }
    @Test fun directOnlyRanking() {
        val p=RoutePolicy
        val links=listOf(p.numeric("10.10.1.31") to 16,p.numeric("fd00:1::1") to 64)
        val hosts=listOf("8.8.8.8","10.11.1.2","fd00:2::1","10.10.9.4","fd00:1::2","2001:4860::1")
        assertEquals(listOf(p.numeric("fd00:1::2"),p.numeric("10.10.9.4"),p.numeric("2001:4860::1"),p.numeric("8.8.8.8")),p.candidates(hosts,links))
        assertFalse(p.global(p.numeric("100.64.1.1")))
        assertFalse(p.global(p.numeric("fd00::1")))
    }
    @Test fun cellularCannotInferPrivateLan() {
        val p = RoutePolicy
        val hosts = listOf("10.10.9.4","100.64.1.3","fd00:1::2","2001:4860::1","8.8.8.8")
        assertEquals(listOf(p.numeric("2001:4860::1"),p.numeric("8.8.8.8")),p.candidates(hosts,emptyList()))
    }
    @Test fun unusableAddressesNeverRankEvenOnMatchingPrefix() {
        val p = RoutePolicy
        val links = listOf(InetAddress.getByName("240.1.2.1") to 24,InetAddress.getByName("0.1.2.1") to 24)
        assertTrue(p.candidates(listOf("240.1.2.2","0.1.2.2"),links).isEmpty())
    }
}
