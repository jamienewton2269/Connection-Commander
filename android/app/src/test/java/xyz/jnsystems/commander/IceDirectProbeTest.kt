package xyz.jnsystems.commander

import org.junit.Assert.*
import org.junit.Test
import java.util.ArrayDeque

class IceDirectProbeTest {
    private val session = "a".repeat(32)
    private val description = "a=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuv\r\na=ice-options:ice2 trickle\r\n"
    private val candidate = "a=candidate:1 1 udp 100 10.0.0.2 5000 typ host"
    private inner class Peer : IceProbePeer {
        var closed = false
        var gotDescription = false
        var gathered = false
        var gatheredBeforeDescription = false
        var remoteFinished = false
        var candidates = 0
        var selected = candidate
        val events = ArrayDeque<NativeIceAgent.Event>()
        override fun description() = this@IceDirectProbeTest.description
        override fun remoteDescription(value:String) { check(!gotDescription); gotDescription = true }
        override fun gather() { check(!gathered); gatheredBeforeDescription = !gotDescription; gathered = true
            events.add(NativeIceAgent.Event.Candidate(candidate)); events.add(NativeIceAgent.Event.Done) }
        override fun candidate(value:String) { check(gathered); candidates++ }
        override fun remoteDone() { remoteFinished = true }
        override fun state() = if (remoteFinished) 4 else 2
        override fun directPair() = selected to candidate
        override fun poll() = events.poll()
        override fun close() { closed = true }
    }
    private inner class Signal(val incoming: List<IceProbeMessage>) : IceProbeSignal {
        val posted = mutableListOf<IceProbeMessage>()
        val offsets = mutableListOf<Int>()
        override fun publish(session:String,message:IceProbeMessage) { assertEquals(this@IceDirectProbeTest.session,session); posted.add(message) }
        override fun poll(session:String,offset:Int):List<IceProbeMessage> { offsets.add(offset); return incoming.drop(offset).take(1) }
    }
    private fun normal() = listOf(IceProbeMessage("description",description), IceProbeMessage("candidate",candidate), IceProbeMessage("done",null), IceProbeMessage("probe_ready",null))
    private fun run(peer:Peer, signal:Signal, authorized:()->Boolean = {true}):Boolean {
        var tick=0L
        return IceDirectProbe.run(peer,signal,session,authorized, false, 1000, {tick}, {tick+=100})
    }
    private fun fails(block:()->Unit) { try { block(); fail("Probe accepted invalid state") } catch (_:IllegalStateException) {} }
    @Test fun completesAndClosesWithoutPayload() {
        val peer=Peer(); val signal=Signal(normal())
        assertTrue(run(peer,signal))
        assertTrue(peer.closed); assertEquals(1,peer.candidates)
        assertEquals(listOf("description","candidate","done","probe_ready"),signal.posted.map{it.kind})
        assertEquals(listOf(0,1,2,3),signal.offsets)
    }
    @Test fun initiatorGathersBeforeRemoteDescription() {
        val p=Peer(); val s=Signal(normal()); var tick=0L
        assertTrue(IceDirectProbe.run(p,s,session,{true},true,1000,{tick},{tick+=100}))
        assertTrue(p.gatheredBeforeDescription); assertTrue(p.closed)
    }
    @Test fun rejectsPeerDoneWithoutCandidate() {
        val p=Peer()
        fails { run(p,Signal(listOf(normal()[0], normal()[2]))) }
        assertTrue(p.closed)
    }
    @Test fun waitsForPeerReadyBeforeClosing() {
        val p=Peer(); val s=Signal(normal().dropLast(1))
        fails { run(p,s) }
        assertTrue(p.closed)
        assertEquals("probe_ready",s.posted.last().kind)
    }
    @Test fun timeoutCloses() {
        val peer=Peer(); fails { run(peer,Signal(emptyList())) }; assertTrue(peer.closed)
    }
    @Test fun rejectsOutOfOrderAndDuplicate() {
        for (messages in listOf(listOf(IceProbeMessage("candidate",candidate)), listOf(normal()[0],normal()[0]))) {
            val p=Peer(); fails { run(p,Signal(messages)) }; assertTrue(p.closed)
        }
    }
    @Test fun revocationClosesBeforePublishing() {
        val p=Peer(); val s=Signal(normal()); fails { run(p,s){false} }; assertTrue(p.closed); assertTrue(s.posted.isEmpty())
    }
    @Test fun unexpectedPayloadCloses() {
        val p=Peer(); p.events.add(NativeIceAgent.Event.Datagram(byteArrayOf(1)))
        fails { run(p,Signal(normal())) }; assertTrue(p.closed)
    }
    @Test fun rejectsNonProbeMessagesAndRelay() {
        for ((kind,value) in listOf("data" to "ignored", "wireguard_key" to "ignored", "candidate" to candidate.replace("typ host","typ relay"), "done" to "ignored", "probe_ready" to "ignored")) {
            try { IceProbeMessage(kind,value); fail("Invalid signalling accepted") } catch (_:IllegalArgumentException) {}
        }
    }
}
