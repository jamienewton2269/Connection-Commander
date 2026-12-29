import XCTest
import Network
@testable import CommanderApple

final class DirectRouteTests: XCTestCase {
    func testNumericRoutePolicy() throws {
        for s in ["localhost","127.0.0.1","::1","0.0.0.0","fe80::1","224.0.0.1","10.0.0.1;cmd","fd00::2%en0"] {
            XCTAssertNil(NumericEndpoint(s))
        }
        let a=try XCTUnwrap(NumericEndpoint("10.10.1.1"))
        let b=try XCTUnwrap(NumericEndpoint("fd00:1::1"))
        let values=DirectRoutePolicy.rank(["8.8.8.8","10.11.1.2","fd00:2::1","10.10.9.4","fd00:1::2","2001:4860::1"],links:[(a.bytes,16),(b.bytes,64)])
        XCTAssertEqual(values.map(\.text),["fd00:1::2","10.10.9.4","2001:4860::1","8.8.8.8"])
        XCTAssertFalse(try XCTUnwrap(NumericEndpoint("100.64.1.1")).global)
        XCTAssertEqual(try XCTUnwrap(NumericEndpoint("::ffff:10.10.1.2")).text,"10.10.1.2")
        let endpoint=try DirectEndpoint(address:"fd00::2",port:5900,service:.vnc)
        XCTAssertEqual(endpoint.hostPort,"[fd00::2]:5900")
        XCTAssertEqual(endpoint.url?.absoluteString,"vnc://[fd00::2]:5900")
        XCTAssertNil(try DirectEndpoint(address:"10.10.1.2",port:5650,service:.ru).url)
    }
    func testActualLocalTCPProbe() async throws {
        let params=NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host:"127.0.0.1",port:.any)
        let listener=try NWListener(using:params)
        let ready=expectation(description:"TCP listener ready")
        listener.stateUpdateHandler={ state in if case .ready=state { ready.fulfill() } }
        listener.newConnectionHandler={ connection in
            connection.start(queue:.global())
            DispatchQueue.global().asyncAfter(deadline:.now()+0.5) { connection.cancel() }
        }
        listener.start(queue:.global())
        defer { listener.cancel() }
        await fulfillment(of:[ready],timeout:4)
        let port=try XCTUnwrap(listener.port)
        let okay=await DirectRouteResolver.probe(address:"127.0.0.1",port:Int(port.rawValue),timeout:2)
        XCTAssertTrue(okay)
    }
}
