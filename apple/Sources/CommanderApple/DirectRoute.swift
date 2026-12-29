import Foundation
import Darwin
import Network

public enum NativeService: String, CaseIterable, Equatable, Hashable {
    case ssh, rdp, vnc, ru
}

struct NumericEndpoint: Hashable {
    let bytes: [UInt8]
    let text: String

    init?(_ raw: String) {
        guard !raw.isEmpty, raw.utf8.count <= 45,
              raw.utf8.allSatisfy({ (48...57).contains($0) ||
                  (65...70).contains($0) || (97...102).contains($0) || $0 == 46 || $0 == 58 }) else { return nil }
        var v4 = in_addr()
        var v6 = in6_addr()
        if raw.withCString({ inet_pton(AF_INET,$0,&v4) }) == 1 {
            bytes = withUnsafeBytes(of: &v4) { Array($0) }
            text = raw
        } else if raw.withCString({ inet_pton(AF_INET6,$0,&v6) }) == 1 {
            let b = withUnsafeBytes(of: &v6) { Array($0) }
            if b.prefix(10).allSatisfy({ $0 == 0 }) && b[10] == 255 && b[11] == 255 {
                let mapped=Array(b.suffix(4)); bytes=mapped; text=mapped.map { String($0) }.joined(separator: ".")
            } else {
                bytes = b; text = raw
            }
        } else { return nil }
        if bytes.allSatisfy({ $0 == 0 }) { return nil }
        if bytes.count == 4 {
            if bytes[0] == 0 || bytes[0] == 127 || bytes[0] >= 224 ||
                (bytes[0] == 169 && bytes[1] == 254) { return nil }
        } else {
            if bytes[0] == 255 || (bytes[0] == 254 && bytes[1] & 192 == 128) ||
                (bytes.prefix(15).allSatisfy({ $0 == 0 }) && bytes[15] == 1) { return nil }
        }
    }
    var global: Bool {
        let x=bytes[0], y=bytes[1]
        if bytes.count == 16 {
            return x & 224 == 32 && !(x == 32 && y == 1 && bytes[2] == 13 && bytes[3] == 184)
        }
        return (1...223).contains(x) && x != 10 && x != 127 &&
            !(x == 100 && (64...127).contains(y)) && !(x == 172 && (16...31).contains(y)) &&
            !(x == 192 && (y == 0 || y == 168)) && !(x == 169 && y == 254) &&
            !(x == 198 && [18,19,51].contains(y)) && !(x == 203 && y == 0)
    }
    func samePrefix(_ local:[UInt8], _ bits:Int) -> Bool {
        guard bytes.count == local.count, bits > 0, bits < bytes.count*8 else { return false }
        return (0..<bits).allSatisfy { (bytes[$0/8] ^ local[$0/8]) & (128 >> ($0%8)) == 0 }
    }
}

public struct DirectEndpoint: Equatable {
    public let address: String
    public let port: Int
    public let service: NativeService
    public init(address: String, port: Int, service: NativeService) throws {
        guard let numeric = NumericEndpoint(address), (1...65535).contains(port) else { throw CommanderError.invalidResponse }
        self.address=numeric.text; self.port=port; self.service=service
    }
    public var hostPort: String { address.contains(":") ? "[\(address)]:\(port)" : "\(address):\(port)" }
    public var url: URL? {
        // RU has no assumed direct URL scheme. User chooses its vendor app.
        guard service != .ru else { return nil }
        return URL(string: "\(service.rawValue)://\(hostPort)")
    }
}

enum DirectRoutePolicy {
    static func rank(_ raw:[String], links:[([UInt8],Int)]) -> [NumericEndpoint] {
        guard raw.count <= 32 else { return [] }
        var seen=Set<[UInt8]>()
        return raw.enumerated().compactMap { index, text -> (NumericEndpoint,Int,Int)? in
            guard let a=NumericEndpoint(text), seen.insert(a.bytes).inserted else { return nil }
            let local=links.contains { a.samePrefix($0.0,$0.1) }
            guard local || a.global else { return nil }
            return (a,(local ? 0:2)+(a.bytes.count == 16 ? 0:1),index)
        }.sorted { $0.1 == $1.1 ? $0.2 < $1.2 : $0.1 < $1.1 }.map { $0.0 }
    }

    private static func rawBytes(_ addr: UnsafePointer<sockaddr>) -> [UInt8]? {
        if addr.pointee.sa_family == sa_family_t(AF_INET) {
            var ip=addr.withMemoryRebound(to:sockaddr_in.self,capacity:1){ $0.pointee.sin_addr }
            return withUnsafeBytes(of:&ip){Array($0)}
        }
        if addr.pointee.sa_family == sa_family_t(AF_INET6) {
            var ip=addr.withMemoryRebound(to:sockaddr_in6.self,capacity:1){ $0.pointee.sin6_addr }
            return withUnsafeBytes(of:&ip){Array($0)}
        }
        return nil
    }
    private static func prefix(_ mask:[UInt8]) -> Int? {
        var n=0, zero=false
        for b in mask {
            for i in 0..<8 {
                if b & (128 >> i) != 0 {
                    if zero { return nil }; n+=1
                } else { zero=true }
            }
        }
        return n
    }
    static func links() -> [([UInt8],Int)] {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first)==0, let initial=first else { return [] }
        defer { freeifaddrs(first) }
        var result:[([UInt8],Int)]=[]
        var next:UnsafeMutablePointer<ifaddrs>?=initial
        while let item=next {
            next=item.pointee.ifa_next
            let value=item.pointee
            let name=String(cString:value.ifa_name)
            // Conservative physical Ethernet/Wi-Fi only. Do not infer VPN LANs.
            guard name.range(of:"^en[0-9]+$",options:.regularExpression) != nil,
                  value.ifa_flags & UInt32(IFF_UP | IFF_RUNNING) == UInt32(IFF_UP | IFF_RUNNING),
                  let a=value.ifa_addr, let m=value.ifa_netmask,
                  let bytes=rawBytes(UnsafePointer(a)), let mask=rawBytes(UnsafePointer(m)),
                  bytes.count==mask.count, let bits=prefix(mask), bits>0,bits<bytes.count*8 else { continue }
            result.append((bytes,bits))
        }
        return result
    }
}

private final class ProbeResult: @unchecked Sendable {
    private let lock=NSLock()
    private var done=false
    func finish(_ value:Bool, _ c:NWConnection, _ continuation:CheckedContinuation<Bool,Never>) {
        lock.lock()
        if done { lock.unlock(); return }
        done=true; lock.unlock()
        c.stateUpdateHandler=nil; c.cancel()
        continuation.resume(returning:value)
    }
}
public enum DirectRouteResolver {
    static func probe(address:String,port:Int,timeout:TimeInterval=1) async -> Bool {
        guard let p=NWEndpoint.Port(rawValue:UInt16(exactly:port) ?? 0), p.rawValue != 0 else { return false }
        let c=NWConnection(host:NWEndpoint.Host(address),port:p,using:.tcp)
        let queue=DispatchQueue(label:"commander.direct-probe")
        let result=ProbeResult()
        return await withCheckedContinuation { continuation in
            c.stateUpdateHandler={ state in
                switch state {
                case .ready: result.finish(true,c,continuation)
                case .failed,.cancelled: result.finish(false,c,continuation)
                default: break
                }
            }
            c.start(queue:queue)
            queue.asyncAfter(deadline:.now()+timeout) { result.finish(false,c,continuation) }
        }
    }
    public static func resolve(record:DeviceRecord, target:String, service:NativeService) async throws -> DirectEndpoint {
        guard record.identity==target,record.online,let port=record.services[service.rawValue],
              (1...65535).contains(port) else { throw CommanderError.invalidResponse }
        for a in DirectRoutePolicy.rank(record.addresses,links:DirectRoutePolicy.links()).prefix(8) {
            if Task.isCancelled { throw CancellationError() }
            if await probe(address:a.text,port:port) {
                return try DirectEndpoint(address:a.text,port:port,service:service)
            }
        }
        throw CommanderError.invalidResponse
    }
}
