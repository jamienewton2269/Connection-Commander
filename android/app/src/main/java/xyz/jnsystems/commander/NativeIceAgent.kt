package xyz.jnsystems.commander

/** Strict initial credentials and numeric direct UDP candidate policy. */
internal object NativeIcePolicy {
    fun description(value: String) {
        require(value.length in 1..4095 && value.all { it in ' ' .. '~' || it == '\r' || it == '\n' })
        val lines = value.trimEnd('\r','\n').lines()
        require(lines.size in 2..3 && lines.count { it.startsWith("a=ice-ufrag:") } == 1 &&
            lines.count { it.startsWith("a=ice-pwd:") } == 1 &&
            lines.all { it.matches(Regex("a=ice-(ufrag|pwd):[A-Za-z0-9+/]{4,256}")) ||
                it == "a=ice-options:trickle" || it == "a=ice-options:ice2 trickle" })
    }
    fun candidate(value: String) {
        require(value.length in 1..255 && value.all { it in ' '..'~' })
        val f = value.trim().split(Regex(" +"))
        require(f.size >= 8 && f[0].matches(Regex("(a=)?candidate:[A-Za-z0-9+/]{1,32}")) &&
            f[1] == "1" && f[2].equals("udp",true) && f[6] == "typ" &&
            f[7] in listOf("host","srflx","prflx"))
        RoutePolicy.numeric(f[4])
        require((f[3].toLongOrNull() ?: 0) in 1..2147483647L &&
            (f[5].toIntOrNull() ?: 0) in 1..65535)
    }
}

/**
 * Experimental direct ICE adapter, not called by the production UI.
 * All native handles are private and serialized; callbacks enqueue bounded
 * data without JVM access. Call close on every failure/termination.
 */
internal class NativeIceAgent(bindAddress: String? = null) : IceProbePeer {
    companion object { init { System.loadLibrary("commander_ice") } }
    private var handle = nativeCreate(bindAddress?.let { RoutePolicy.numeric(it); it }).also { check(it != 0L) }
    private var gathering = false
    private var remoteSet = false

    sealed class Event {
        data class State(val value:Int): Event()
        data class Candidate(val value:String): Event()
        data object Done: Event()
        data class Datagram(val value:ByteArray): Event()
    }
    private fun opened():Long = handle.also { check(it != 0L) }
    private fun command(op:Int, text:String?=null) { check(nativeCommand(opened(),op,text)==0) }
    @Synchronized override fun description():String {
        check(!gathering)
        return nativeDescription(opened()).also { NativeIcePolicy.description(it) }
    }
    @Synchronized override fun remoteDescription(value:String) {
        check(!remoteSet && !gathering)
        NativeIcePolicy.description(value)
        command(3,value); remoteSet=true
    }
    @Synchronized override fun gather() { check(remoteSet && !gathering); command(1); gathering=true }
    @Synchronized override fun candidate(value:String) { check(remoteSet); NativeIcePolicy.candidate(value); command(4,value) }
    @Synchronized override fun remoteDone() { check(remoteSet); command(2) }
    @Synchronized override fun state():Int = nativeState(opened())
    @Synchronized override fun directPair():Pair<String,String>? {
        val p = nativeSelected(opened()) ?: return null
        check(p.size==2)
        NativeIcePolicy.candidate(p[0]); NativeIcePolicy.candidate(p[1])
        return p[0] to p[1]
    }
    @Synchronized fun send(bytes:ByteArray) {
        require(bytes.size in 1..1200)
        check(state() in 3..4 && directPair()!=null)
        check(nativeSend(opened(),bytes)==0)
    }
    @Synchronized override fun poll():Event? {
        val data=nativePoll(opened()) ?: return null
        check(data.isNotEmpty())
        return when(data[0].toInt()) {
            1 -> { check(data.size==2); Event.State(data[1].toInt()) }
            2 -> Event.Candidate(data.copyOfRange(1,data.size).toString(Charsets.US_ASCII))
            3 -> { check(data.size==1); Event.Done }
            4 -> Event.Datagram(data.copyOfRange(1,data.size))
            else -> error("Unknown ICE event")
        }
    }
    @Synchronized override fun close() {
        val h=handle; handle=0L
        if(h!=0L) nativeClose(h)
    }
    private external fun nativeCreate(bindAddress:String?):Long
    private external fun nativeClose(handle:Long)
    private external fun nativeCommand(handle:Long,op:Int,text:String?):Int
    private external fun nativeDescription(handle:Long):String
    private external fun nativeState(handle:Long):Int
    private external fun nativeSelected(handle:Long):Array<String>?
    private external fun nativePoll(handle:Long):ByteArray?
    private external fun nativeSend(handle:Long,bytes:ByteArray):Int
}
