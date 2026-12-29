package xyz.jnsystems.commander

import java.net.InetAddress
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.Socket
import android.content.Context
import android.net.ConnectivityManager
import org.json.JSONObject

object RoutePolicy {
    val services = listOf("rdp", "ru", "ssh", "vnc")
    fun numeric(raw: String): InetAddress {
        if (raw.contains(":")) require(raw.matches(Regex("[0-9A-Fa-f:.]+")))
        else {
            require(raw.matches(Regex("[0-9]{1,3}(\\.[0-9]{1,3}){3}")))
            require(raw.split(".").all { it.toInt() in 0..255 && (it.length == 1 || !it.startsWith("0")) })
        }
        return InetAddress.getByName(raw).also {
            require(!it.isAnyLocalAddress && !it.isLoopbackAddress &&
                !it.isMulticastAddress && !it.isLinkLocalAddress)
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

object DirectRoutes {
    fun resolve(context: Context, record: JSONObject, target: String, service: String): Pair<String,Int> {
        require(record.optString("identity") == target && record.optBoolean("online"))
        require(service in RoutePolicy.services)
        val port = record.getJSONObject("services").getInt(service)
        require(port in 1..65535)
        val raw = record.getJSONArray("addresses")
        require(raw.length() <= 32)
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val links = cm.allNetworks.flatMap { network ->
            cm.getLinkProperties(network)?.linkAddresses.orEmpty().map { it.address to it.prefixLength }
        }
        val candidates = RoutePolicy.candidates((0 until raw.length()).map { raw.getString(it) },links)
        for (a in candidates.take(8)) {
            try {
                Socket().use { it.connect(InetSocketAddress(a,port),1000) }
                return a.hostAddress!! to port
            } catch (_: java.io.IOException) { }
        }
        throw java.io.IOException("No direct route")
    }
}
