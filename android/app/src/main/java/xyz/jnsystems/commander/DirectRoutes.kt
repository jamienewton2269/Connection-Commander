package xyz.jnsystems.commander

import java.net.InetAddress
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.Socket
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import org.json.JSONObject

object RoutePolicy {
    val services = listOf("rdp", "ru", "ssh", "vnc")
    fun numeric(raw: String): InetAddress {
        require(raw.length <= 45)
        if (raw.contains(":")) require(raw.matches(Regex("[0-9A-Fa-f:.]+")))
        else {
            require(raw.matches(Regex("[0-9]{1,3}(\\.[0-9]{1,3}){3}")))
            require(raw.split(".").all { it.toInt() in 0..255 && (it.length == 1 || !it.startsWith("0")) })
        }
        return InetAddress.getByName(raw).also {
            require(!it.isAnyLocalAddress && !it.isLoopbackAddress &&
                !it.isMulticastAddress && !it.isLinkLocalAddress)
            val bytes = it.address.map { b -> b.toInt() and 255 }
            if (bytes.size == 4) require(bytes[0] in 1..223)
            else require(bytes.take(12).any { b -> b != 0 })
        }
    }
    fun samePrefix(a: InetAddress, b: InetAddress, bits: Int): Boolean {
        val x = a.address; val y = b.address
        if (x.size != y.size || bits <= 0 || bits >= x.size * 8) return false
        return (0 until bits).all { ((x[it/8].toInt() xor y[it/8].toInt()) and (128 shr (it%8))) == 0 }
    }
    fun global(a: InetAddress): Boolean {
        val b = a.address.map { it.toInt() and 255 }; val x=b[0]; val y=b[1]
        if (b.size == 16) return (x and 224) == 32 &&
            !(x == 32 && y == 1 && b[2] == 13 && b[3] == 184)
        return x in 1..223 && x != 10 && x != 127 &&
            !(x==100 && y in 64..127) && !(x==172 && y in 16..31) &&
            !(x==192 && y in listOf(0,168)) && !(x==169 && y==254) &&
            !(x==198 && y in listOf(18,19,51)) && !(x==203 && y==0)
    }
    fun candidates(raw: List<String>, links: List<Pair<InetAddress, Int>>): List<InetAddress> {
        require(raw.size <= 32)
        return raw.mapNotNull { runCatching { numeric(it) }.getOrNull() }.distinct()
            .mapNotNull { a ->
                val local = links.any { samePrefix(a,it.first,it.second) }
                if (!local && !global(a)) null else a to ((if (local) 0 else 2) + if (a is Inet6Address) 0 else 1)
            }.sortedBy { it.second }.map { it.first }
    }
    fun endpoint(a: String, port: Int): String {
        require(port in 1..65535)
        numeric(a)
        return if (a.contains(":")) "[$a]:$port" else "$a:$port"
    }
}

/**
 * A direct launch is eligible only on the application's current physical default
 * network. Never select a secondary network or bind around a configured VPN.
 * A third-party viewer can have different per-app routing: this is a probe,
 * not a guarantee about the viewer's subsequent traffic.
 */
object DirectRoutes {
    data class Resolved(val address: String, val port: Int, val network: Network)
    private data class Snapshot(val network: Network, val links: List<Pair<InetAddress, Int>>)

    private fun snapshot(context: Context): Snapshot? {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val network = cm.activeNetwork ?: return null
        val caps = cm.getNetworkCapabilities(network) ?: return null
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return null
        val lan = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        if (!lan && !caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return null
        val properties = cm.getLinkProperties(network) ?: return null
        val links = if (lan) properties.linkAddresses.map { it.address to it.prefixLength } else emptyList()
        if (cm.activeNetwork != network) return null
        return Snapshot(network, links)
    }

    fun stillCurrent(context: Context, route: Resolved): Boolean {
        val current = snapshot(context) ?: return false
        if (current.network != route.network) return false
        return RoutePolicy.candidates(listOf(route.address), current.links).isNotEmpty()
    }

    fun resolve(context: Context, record: JSONObject, target: String, service: String): Resolved {
        require(record.opt("identity") == target && record.opt("online") == true)
        require(service in RoutePolicy.services)
        val port = record.getJSONObject("services").get(service)
        require(port is Int && port in 1..65535)
        val raw = record.getJSONArray("addresses")
        require(raw.length() <= 32)
        val current = snapshot(context) ?: throw java.io.IOException("No eligible physical default network")
        val candidates = RoutePolicy.candidates((0 until raw.length()).map { raw.get(it) as? String ?: throw java.io.IOException("Invalid address") }, current.links)
        for (a in candidates.take(8)) {
            val route = Resolved(a.hostAddress!!, port, current.network)
            if (!stillCurrent(context, route)) break
            try {
                Socket().use { it.connect(InetSocketAddress(a,port),1000) }
                if (stillCurrent(context, route)) return route
                break
            } catch (_: java.io.IOException) { }
        }
        throw java.io.IOException("No direct route")
    }
}
