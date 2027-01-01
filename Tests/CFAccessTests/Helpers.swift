import Foundation
import XCTest

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

@testable import CFAccess

/// An unsigned JWT with the given claims. The claims are read without checking the signature, so this is enough.
func makeJWT(_ claims: String) -> String {
    func b64url(_ s: String) -> String {
        Data(s.utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
    return b64url(#"{"alg":"none","typ":"JWT"}"#) + "." + b64url(claims) + ".sig"
}

func makeResponse(_ url: URL, _ code: Int, _ headers: [String: String] = [:]) -> HTTPURLResponse {
    HTTPURLResponse(url: url, statusCode: code, httpVersion: "HTTP/1.1", headerFields: headers)!
}

/// Records what a fake transport was sent and answers from a list.
final class FakeServer {
    struct Answer {
        var code: Int
        var headers: [String: String] = [:]
        var body: Data = Data()
    }

    var answers: [Answer]
    var requests: [URLRequest] = []

    init(_ answers: [Answer]) { self.answers = answers }

    func handle(_ request: URLRequest) -> (Data, HTTPURLResponse) {
        requests.append(request)
        let a = answers.isEmpty ? Answer(code: 500) : answers.removeFirst()
        return (a.body, makeResponse(request.url!, a.code, a.headers))
    }
}

final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0

    func increment() {
        lock.lock()
        count += 1
        lock.unlock()
    }

    var value: Int {
        lock.lock()
        defer { lock.unlock() }
        return count
    }
}

struct LoginFailed: Error {}

let loginRedirect = FakeServer.Answer(
    code: 302, headers: ["Location": "https://team.cloudflareaccess.com/cdn-cgi/access/login/app.example.com?kid=1"])
