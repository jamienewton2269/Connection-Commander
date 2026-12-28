import XCTest
@testable import CommanderApple

final class CommanderAppleTests: XCTestCase {
    func testOrigin() throws {
        XCTAssertEqual(try DirectoryOrigin("https://Directory.Example.org:443/").value,
                       "https://directory.example.org")
        for bad in ["http://example.org", "https://user@example.org", "https://example.org/path",
                    "https://example.org?x=1", "https://example.org#x", "https://example.org:0"] {
            XCTAssertThrowsError(try DirectoryOrigin(bad), bad)
        }
    }
    func testCredentials() throws {
        let origin = try DirectoryOrigin("https://example.org")
        let c = try DeviceCredentials(origin: origin, identity: "mac.test", token: "test-token")
        XCTAssertEqual(try JSONDecoder().decode(DeviceCredentials.self, from: JSONEncoder().encode(c)), c)
        XCTAssertThrowsError(try DeviceCredentials(origin: origin, identity: "bad\n", token: "token"))
        XCTAssertThrowsError(try DeviceCredentials(origin: origin, identity: "good", token: "bad\n"))
        XCTAssertTrue(invitationValid(String(repeating: "A", count: 43)))
        XCTAssertFalse(invitationValid(String(repeating: "A", count: 42) + "."))
    }
    func testOriginBinding() async throws {
        let c = try DeviceCredentials(origin: DirectoryOrigin("https://example.org"),
                                      identity: "mac", token: "test")
        let client = DirectoryClient(origin: try DirectoryOrigin("https://other.example.org"))
        do {
            _ = try await client.lookup(identity: "host", credentials: c)
            XCTFail("Expected origin mismatch before network access")
        } catch CommanderError.originMismatch {
        } catch { XCTFail("Unexpected error: \(error)") }
    }
}
