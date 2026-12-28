import Foundation

public enum CommanderError: Error, Equatable {
    case invalidOrigin, invalidIdentity, invalidInvitation, invalidCredential
    case invalidResponse, originMismatch, httpStatus(Int), keychain(Int32)
}

public struct DirectoryOrigin: Equatable, Codable {
    public let value: String

    public init(_ text: String) throws {
        guard var c = URLComponents(string: text.trimmingCharacters(in: .whitespacesAndNewlines)),
              c.scheme?.lowercased() == "https", let host = c.host, !host.isEmpty,
              c.user == nil, c.password == nil, c.query == nil, c.fragment == nil,
              c.path.isEmpty || c.path == "/",
              c.port == nil || (1...65535).contains(c.port!) else {
            throw CommanderError.invalidOrigin
        }
        c.scheme = "https"; c.host = host.lowercased(); c.path = ""
        if c.port == 443 { c.port = nil }
        guard let normalized = c.url?.absoluteString else { throw CommanderError.invalidOrigin }
        value = normalized
    }
    public init(from decoder: Decoder) throws {
        let text = try decoder.singleValueContainer().decode(String.self)
        try self.init(text)
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(value)
    }
}

func identityValid(_ value: String) -> Bool {
    let b = Array(value.utf8)
    return (1...128).contains(b.count) && b.allSatisfy {
        (65...90).contains($0) || (97...122).contains($0) ||
        (48...57).contains($0) || $0 == 46 || $0 == 95 || $0 == 45
    }
}
func invitationValid(_ value: String) -> Bool {
    value.utf8.count == 43 && value.utf8.allSatisfy {
        (65...90).contains($0) || (97...122).contains($0) ||
        (48...57).contains($0) || $0 == 95 || $0 == 45
    }
}

public struct DeviceCredentials: Codable, Equatable {
    public let origin: DirectoryOrigin
    public let identity: String
    public let token: String
    public init(origin: DirectoryOrigin, identity: String, token: String) throws {
        guard identityValid(identity), (1...512).contains(token.utf8.count),
              token.utf8.allSatisfy({ (33...126).contains($0) }) else {
            throw CommanderError.invalidCredential
        }
        self.origin = origin; self.identity = identity; self.token = token
    }
    private enum CodingKeys: String, CodingKey { case origin, identity, token }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(origin: c.decode(DirectoryOrigin.self, forKey: .origin),
                      identity: c.decode(String.self, forKey: .identity),
                      token: c.decode(String.self, forKey: .token))
    }
}

public struct DeviceRecord: Decodable, Equatable {
    public let identity: String
    public let name: String
    public let addresses: [String]
    public let services: [String: Int]
    public let online: Bool
}

private final class NoRedirect: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

public final class DirectoryClient {
    public let origin: DirectoryOrigin
    private let session: URLSession

    public init(origin: DirectoryOrigin) {
        self.origin = origin
        let c = URLSessionConfiguration.ephemeral
        c.timeoutIntervalForRequest = 8
        c.timeoutIntervalForResource = 15
        c.httpShouldSetCookies = false
        c.httpCookieStorage = nil
        c.urlCredentialStorage = nil
        c.requestCachePolicy = .reloadIgnoringLocalCacheData
        session = URLSession(configuration: c, delegate: NoRedirect(), delegateQueue: nil)
    }
    deinit { session.invalidateAndCancel() }

    private func post<Response: Decodable>(_ path: String, body: [String: String],
                                           credentials: DeviceCredentials? = nil,
                                           maxBytes: Int = 16384) async throws -> Response {
        guard let url = URL(string: origin.value + path) else { throw CommanderError.invalidOrigin }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let c = credentials {
            guard c.origin == origin else { throw CommanderError.originMismatch }
            request.setValue(c.identity, forHTTPHeaderField: "X-Device-ID")
            request.setValue("Bearer " + c.token, forHTTPHeaderField: "Authorization")
        }
        request.httpBody = try JSONEncoder().encode(body)
        let (bytes, response) = try await session.bytes(for: request)
        guard let http = response as? HTTPURLResponse else { throw CommanderError.invalidResponse }
        guard http.statusCode == 200 else { throw CommanderError.httpStatus(http.statusCode) }
        var data = Data()
        for try await byte in bytes {
            guard data.count < maxBytes else { throw CommanderError.invalidResponse }
            data.append(byte)
        }
        return try JSONDecoder().decode(Response.self, from: data)
    }

    public func enroll(invitation: String) async throws -> DeviceCredentials {
        guard invitationValid(invitation) else { throw CommanderError.invalidInvitation }
        struct Reply: Decodable { let identity: String; let token: String }
        let r: Reply = try await post("/v1/enroll", body: ["invitation": invitation], maxBytes: 1024)
        guard invitationValid(r.token) else { throw CommanderError.invalidResponse }
        return try DeviceCredentials(origin: origin, identity: r.identity, token: r.token)
    }

    public func lookup(identity: String, credentials: DeviceCredentials) async throws -> DeviceRecord {
        guard identityValid(identity) else { throw CommanderError.invalidIdentity }
        let r: DeviceRecord = try await post("/v1/lookup", body: ["identity": identity], credentials: credentials)
        guard r.identity == identity, r.addresses.count <= 32, r.services.count <= 16,
              r.services.values.allSatisfy({ (1...65535).contains($0) }) else {
            throw CommanderError.invalidResponse
        }
        return r
    }
}
