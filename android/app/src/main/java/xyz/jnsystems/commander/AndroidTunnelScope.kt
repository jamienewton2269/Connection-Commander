package xyz.jnsystems.commander

/**
 * Mobile subset of the version-one reciprocal service contract.
 * IPv4/TCP viewer only; parsing does not authorize a peer or activate a VPN.
 * Do not use URI parsing or DNS for the synthetic private endpoint addresses.
 */
internal data class AndroidTunnelScope(
    val local: String, val peer: String, val servicePort: Int
) {
    internal val localIp = privateIpv4(local)
    internal val peerIp = privateIpv4(peer)

    init {
        require(localIp != peerIp && servicePort in 1..65535)
    }

    val localRoute get() = "$local/32"
    val peerRoute get() = "$peer/32"

    fun message(): Map<String, Any> = mapOf(
        "version" to 1, "local" to local, "peer" to peer,
        "service_port" to servicePort, "role" to "viewer", "protocol" to "tcp"
    )

    // Exact schema, type, protocol, addresses, role and port. The caller must
    // separately verify that the authenticated selected host sent this message.
    fun matchesAuthenticatedHost(value: Map<String, Any?>): Boolean {
        return value == mapOf(
            "version" to 1, "local" to peer, "peer" to local,
            "service_port" to servicePort, "role" to "host", "protocol" to "tcp"
        )
    }

    companion object {
        private fun privateIpv4(value: String): Int {
            require(value.length in 7..15)
            val octets = value.split('.')
            require(octets.size == 4)
            val n = octets.map {
                require(it.matches(Regex("0|[1-9][0-9]{0,2}")))
                it.toInt().also { number -> require(number in 0..255) }
            }
            require(n[0] == 10 || (n[0] == 172 && n[1] in 16..31) ||
                (n[0] == 192 && n[1] == 168))
            return n.fold(0) { sum, byte -> (sum shl 8) or byte }
        }
    }
}

/**
 * Bounded guard for plaintext packets at the future mobile tunnel boundary.
 * Not a TCP implementation: Android's TCP stack still validates sequences,
 * checksums and connections. Never pass raw TUN data around this guard.
 *
 * Only an outbound SYN from the authorised viewer can establish a permitted
 * tuple. Reject unsolicited inbound, fragments, options, non-TCP and all
 * unrelated addresses/ports. Session owner is responsible for closing on
 * underlay loss, revocation, timeout or user stop.
 */
internal class AndroidTunnelPacketGate(
    private val scope: AndroidTunnelScope,
    lifetimeSeconds: Int,
    private val nowMillis: () -> Long,
    private val maxFlows: Int = 128
) {
    private enum class State { OPENING, ESTABLISHED }
    private val flows = mutableMapOf<Int, State>()
    private val started = nowMillis()
    private val lifetimeMillis: Long
    private var closed = false

    init {
        require(lifetimeSeconds in 1..86400 && maxFlows in 1..128)
        lifetimeMillis = lifetimeSeconds * 1000L
    }

    @Synchronized fun close() {
        closed = true
        flows.clear()
    }

    @Synchronized fun allowOutbound(packet: ByteArray): Boolean = allow(packet, true)
    @Synchronized fun allowInbound(packet: ByteArray): Boolean = allow(packet, false)

    private fun allow(p: ByteArray, outbound: Boolean): Boolean {
        val current = nowMillis()
        if (closed || current < started || current - started >= lifetimeMillis) {
            close()
            return false
        }
        // Exact IPv4 packet length; no IPv4 options, fragmentation or padding.
        if (p.size !in 40..1100 || u8(p,0) != 0x45 || u16(p,2) != p.size ||
            (u16(p,6) and 0xbfff) != 0 || u8(p,9) != 6) return false
        val src = i32(p,12)
        val dst = i32(p,16)
        if (outbound && (src != scope.localIp || dst != scope.peerIp)) return false
        if (!outbound && (src != scope.peerIp || dst != scope.localIp)) return false
        val sourcePort = u16(p,20)
        val destPort = u16(p,22)
        if (sourcePort == 0 || destPort == 0) return false
        if ((if (outbound) destPort else sourcePort) != scope.servicePort) return false
        val tcpHeader = (u8(p,32) ushr 4) * 4
        if (tcpHeader < 20 || 20 + tcpHeader > p.size) return false
        val flags = u8(p,33)
        val syn = flags and 2 != 0
        val ack = flags and 16 != 0
        val fin = flags and 1 != 0
        val rst = flags and 4 != 0
        if (syn && (fin || rst)) return false
        val port = if (outbound) sourcePort else destPort
        val state = flows[port]
        if (state == null) {
            if (!outbound || !syn || ack || flows.size >= maxFlows) return false
            flows[port] = State.OPENING
            return true
        }
        if (rst) {
            // Allow abort of an opening/established tuple, never create one.
            flows.remove(port)
            return true
        }
        if (state == State.OPENING) {
            if (outbound) return syn && !ack
            if (!syn || !ack) return false
            flows[port] = State.ESTABLISHED
            return true
        }
        // No new inbound connection, even from the authorised peer/service.
        if (syn) return !outbound && ack
        return ack || fin
    }

    private fun u8(a: ByteArray,i: Int) = a[i].toInt() and 255
    private fun u16(a: ByteArray,i: Int) = (u8(a,i) shl 8) or u8(a,i+1)
    private fun i32(a: ByteArray,i: Int) = (u16(a,i) shl 16) or u16(a,i+2)
}
