package xyz.jnsystems.commander

import java.nio.ByteBuffer
import org.junit.Assert.*
import org.junit.Test

class AndroidTunnelScopeTest {
    private val scope = AndroidTunnelScope("10.222.0.1","10.222.0.2",3389)

    private fun packet(outbound:Boolean, flags:Int, clientPort:Int=45000,
                       servicePort:Int=3389, otherPeer:Boolean=false):ByteArray {
        val b=ByteBuffer.allocate(40)
        b.put(0,0x45.toByte())
        b.putShort(2,40.toShort())
        b.put(8,64.toByte())
        b.put(9,6.toByte())
        val peer=if(otherPeer) 0x0ade0003 else 0x0ade0002
        b.putInt(12,if(outbound) 0x0ade0001 else peer)
        b.putInt(16,if(outbound) peer else 0x0ade0001)
        b.putShort(20,(if(outbound) clientPort else servicePort).toShort())
        b.putShort(22,(if(outbound) servicePort else clientPort).toShort())
        b.put(32,0x50.toByte())
        b.put(33,flags.toByte())
        return b.array()
    }

    @Test fun contractExactAndReciprocal() {
        val matching = mapOf("version" to 1,"local" to "10.222.0.2","peer" to "10.222.0.1",
            "service_port" to 3389,"role" to "host","protocol" to "tcp")
        assertEquals("10.222.0.2/32",scope.peerRoute)
        assertEquals("10.222.0.1/32",scope.localRoute)
        assertTrue(scope.matchesAuthenticatedHost(matching))
        for (bad in listOf(matching+("version" to 2), matching+("role" to "viewer"),
            matching+("service_port" to "3389"),matching+("protocol" to "udp"),
            matching+("local" to "10.222.0.3"),matching+("extra" to true))) {
            assertFalse(scope.matchesAuthenticatedHost(bad))
        }
        for (a in listOf("8.8.8.8","127.0.0.1","10.222.00.1","10.222.0.2","fd00::1","10.222.0.256")) {
            try { AndroidTunnelScope(a,"10.222.0.2",3389); fail("Accepted invalid local address") }
            catch (_:IllegalArgumentException) { }
        }
    }

    @Test fun viewerInitiatedOnlyAndScopedPort() {
        val g=AndroidTunnelPacketGate(scope,60,{0L})
        assertFalse(g.allowInbound(packet(false,2)))
        assertFalse(g.allowInbound(packet(false,18)))
        assertFalse(g.allowOutbound(packet(true,16)))
        assertFalse(g.allowOutbound(packet(true,2,servicePort=22)))
        assertFalse(g.allowOutbound(packet(true,2,otherPeer=true)))
        assertTrue(g.allowOutbound(packet(true,2)))
        assertTrue(g.allowOutbound(packet(true,2))) // retransmit
        assertFalse(g.allowInbound(packet(false,16))) // before handshake
        assertFalse(g.allowInbound(packet(false,18,clientPort=45001)))
        assertTrue(g.allowInbound(packet(false,18)))
        assertFalse(g.allowInbound(packet(false,2)))
        assertFalse(g.allowInbound(packet(false,16,servicePort=22)))
        assertTrue(g.allowOutbound(packet(true,16)))
        assertTrue(g.allowInbound(packet(false,16)))
        assertTrue(g.allowInbound(packet(false,20))) // reset closes tuple
        assertFalse(g.allowInbound(packet(false,16)))
    }

    @Test fun rejectMalformedOrNonTcp() {
        val g=AndroidTunnelPacketGate(scope,60,{0L})
        val p=packet(true,2)
        for (bad in listOf(p.copyOf(39),p.copyOf(41),
            p.clone().also { it[0]=0x46 },p.clone().also { it[6]=0x20 },
            p.clone().also { it[7]=1 },p.clone().also { it[9]=17 },
            p.clone().also { it[32]=0x40 },p.clone().also { it[32]=0x60 },
            packet(true,3),packet(true,2,clientPort=0))) {
            assertFalse(g.allowOutbound(bad))
        }
        assertTrue(g.allowOutbound(p.clone().also { it[6]=0x40 })) // DF is allowed
    }

    @Test fun boundedAndExpired() {
        var clock=100L
        val g=AndroidTunnelPacketGate(scope,1,{clock},maxFlows=1)
        assertTrue(g.allowOutbound(packet(true,2)))
        assertFalse(g.allowOutbound(packet(true,2,clientPort=45001)))
        clock=1100
        assertFalse(g.allowInbound(packet(false,18)))
        assertFalse(g.allowOutbound(packet(true,2)))
        val cancelled=AndroidTunnelPacketGate(scope,60,{clock})
        cancelled.close()
        assertFalse(cancelled.allowOutbound(packet(true,2)))
    }
}
