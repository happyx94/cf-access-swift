import Foundation
import XCTest

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

@testable import CFAccess

final class FlowTests: XCTestCase {
    let appURL = URL(string: "https://app.example.com/api")!
    let fixedNow = Date(timeIntervalSince1970: 1_900_000_000)
    let freshJWT = makeJWT(#"{"exp":2000000000}"#)
    let oldJWT = makeJWT(#"{"exp":1800000000}"#)

    func makeAccess(
        serviceToken: ServiceToken? = nil, store: MemoryTokenStore = MemoryTokenStore(),
        placement: CloudflareAccess.Placement = .header, login: CloudflareAccess.LoginHandler? = nil
    ) throws -> CloudflareAccess {
        let now = fixedNow
        return try CloudflareAccess(
            .init(
                hosts: ["app.example.com", "*.lab.example.com"], serviceToken: serviceToken, store: store,
                placement: placement, login: login, now: { now }))
    }

    func testConfigurationErrors() {
        XCTAssertThrowsError(try CloudflareAccess(.init()))
        XCTAssertThrowsError(try CloudflareAccess(.init(hosts: ["a.com"], expirySkew: -1)))
        XCTAssertThrowsError(
            try CloudflareAccess(.init(hosts: ["a.com"], serviceToken: ServiceToken(clientID: "", clientSecret: "x"))))
    }

    func testServiceTokenOnlyForListedHTTPSHosts() throws {
        let access = try makeAccess(serviceToken: ServiceToken(clientID: "id.access", clientSecret: "sec"))
        let yes = access.authorize(URLRequest(url: appURL))
        XCTAssertEqual(yes.value(forHTTPHeaderField: "CF-Access-Client-Id"), "id.access")
        XCTAssertEqual(yes.value(forHTTPHeaderField: "CF-Access-Client-Secret"), "sec")
        XCTAssertNotNil(
            access.authorize(URLRequest(url: URL(string: "https://x.lab.example.com/")!))
                .value(forHTTPHeaderField: "CF-Access-Client-Id"))
        for other in ["http://app.example.com/", "https://other.example.com/", "https://lab.example.com/"] {
            let r = access.authorize(URLRequest(url: URL(string: other)!))
            XCTAssertNil(r.value(forHTTPHeaderField: "CF-Access-Client-Id"), other)
        }
    }

    func testPerHostServiceTokenAndSingleHeader() throws {
        let access = try CloudflareAccess(
            .init(serviceTokens: [
                .init(host: "a.example.com", token: ServiceToken(clientID: "a", clientSecret: "1", headerName: "Authorization")),
                .init(host: "*.example.com", token: ServiceToken(clientID: "b", clientSecret: "2")),
            ]))
        let a = access.authorize(URLRequest(url: URL(string: "https://a.example.com/")!))
        XCTAssertEqual(
            a.value(forHTTPHeaderField: "Authorization"), #"{"cf-access-client-id":"a","cf-access-client-secret":"1"}"#)
        XCTAssertNil(a.value(forHTTPHeaderField: "CF-Access-Client-Id"))
        let b = access.authorize(URLRequest(url: URL(string: "https://b.example.com/")!))
        XCTAssertEqual(b.value(forHTTPHeaderField: "CF-Access-Client-Id"), "b")
    }

    func testStoredTokenPlacement() throws {
        let store = MemoryTokenStore()
        store.setToken(try AccessToken(jwt: freshJWT), for: "app.example.com")
        let header = try makeAccess(store: store).authorize(URLRequest(url: appURL))
        XCTAssertEqual(header.value(forHTTPHeaderField: "cf-access-token"), freshJWT)

        var withCookie = URLRequest(url: appURL)
        withCookie.setValue("theme=dark", forHTTPHeaderField: "Cookie")
        let cookie = try makeAccess(store: store, placement: .cookie).authorize(withCookie)
        XCTAssertEqual(cookie.value(forHTTPHeaderField: "Cookie"), "theme=dark; CF_Authorization=\(freshJWT)")
        XCTAssertNil(cookie.value(forHTTPHeaderField: "cf-access-token"))
    }

    func testExpiredStoredTokenIsDropped() async throws {
        let store = MemoryTokenStore()
        store.setToken(try AccessToken(jwt: oldJWT), for: "app.example.com")
        let access = try makeAccess(store: store)
        let server = FakeServer([loginRedirect])
        do {
            _ = try await access.send(URLRequest(url: appURL)) { server.handle($0) }
            XCTFail("expected a challenge")
        } catch let e as AccessError {
            XCTAssertEqual(e.challenge.reason, .tokenExpired)
        }
        XCTAssertNil(server.requests[0].value(forHTTPHeaderField: "cf-access-token"))
        XCTAssertNil(store.token(for: "app.example.com"))
    }

    func testLoginThenRetry() async throws {
        let calls = Counter()
        let jwt = freshJWT
        let store = MemoryTokenStore()
        let access = try makeAccess(store: store) { challenge in
            calls.increment()
            XCTAssertEqual(challenge.reason, .loginRequired)
            return try AccessToken(jwt: jwt)
        }
        let server = FakeServer([loginRedirect, .init(code: 200, body: Data("ok".utf8))])
        let (data, response) = try await access.send(URLRequest(url: appURL)) { server.handle($0) }
        XCTAssertEqual(response.statusCode, 200)
        XCTAssertEqual(String(decoding: data, as: UTF8.self), "ok")
        XCTAssertEqual(calls.value, 1)
        XCTAssertEqual(server.requests.count, 2)
        XCTAssertNil(server.requests[0].value(forHTTPHeaderField: "cf-access-token"))
        XCTAssertEqual(server.requests[1].value(forHTTPHeaderField: "cf-access-token"), jwt)
        XCTAssertEqual(store.token(for: "app.example.com")?.jwt, jwt)
    }

    func testLoginFailureIsReported() async throws {
        let access = try makeAccess { _ in throw LoginFailed() }
        let server = FakeServer([loginRedirect])
        do {
            _ = try await access.send(URLRequest(url: appURL)) { server.handle($0) }
            XCTFail("expected a challenge")
        } catch let e as AccessError {
            XCTAssertTrue(e.loginError is LoginFailed)
            XCTAssertTrue(e.description.contains("sign-in failed"))
        }
        XCTAssertEqual(server.requests.count, 1)
    }

    func testRejectedServiceTokenSkipsLogin() async throws {
        let calls = Counter()
        let access = try makeAccess(serviceToken: ServiceToken(clientID: "id", clientSecret: "bad")) { _ in
            calls.increment()
            return nil
        }
        let server = FakeServer([
            .init(code: 401, headers: ["CF-Ray": "1", "WWW-Authenticate": "cloudflare-access"])
        ])
        do {
            _ = try await access.send(URLRequest(url: appURL)) { server.handle($0) }
            XCTFail("expected a challenge")
        } catch let e as AccessError {
            XCTAssertEqual(e.challenge.reason, .serviceTokenRejected)
        }
        XCTAssertEqual(calls.value, 0)
    }

    func testDeniedKeepsToken() async throws {
        let store = MemoryTokenStore()
        store.setToken(try AccessToken(jwt: freshJWT), for: "app.example.com")
        let access = try makeAccess(store: store)
        let server = FakeServer([
            .init(code: 403, headers: ["CF-Ray": "1", "Content-Type": "application/json"], body: Data(#"{"aud":"a","ray_id":"b"}"#.utf8))
        ])
        do {
            _ = try await access.send(URLRequest(url: appURL)) { server.handle($0) }
            XCTFail("expected a challenge")
        } catch let e as AccessError {
            XCTAssertEqual(e.challenge.reason, .denied)
        }
        XCTAssertNotNil(store.token(for: "app.example.com"))
    }

    func testOtherHostsPassThrough() async throws {
        let access = try makeAccess(serviceToken: ServiceToken(clientID: "id", clientSecret: "sec"))
        let server = FakeServer([loginRedirect])
        let (_, response) = try await access.send(URLRequest(url: URL(string: "https://other.example.com/")!)) {
            server.handle($0)
        }
        XCTAssertEqual(response.statusCode, 302)
        XCTAssertNil(server.requests[0].value(forHTTPHeaderField: "CF-Access-Client-Id"))
    }

    func testSetCookieCapture() async throws {
        let store = MemoryTokenStore()
        let access = try makeAccess(store: store)
        let jwt = freshJWT
        let server = FakeServer([
            .init(code: 200, headers: ["Set-Cookie": "CF_Authorization=\(jwt); Path=/; Secure; HttpOnly"]),
            .init(code: 200, headers: ["Set-Cookie": "CF_Authorization=; Max-Age=0; Path=/"]),
        ])
        _ = try await access.send(URLRequest(url: appURL)) { server.handle($0) }
        XCTAssertEqual(store.token(for: "app.example.com")?.jwt, jwt)
        _ = try await access.send(URLRequest(url: appURL)) { server.handle($0) }
        XCTAssertNil(store.token(for: "app.example.com"))
    }

    func testSetCookieValueParsing() {
        XCTAssertEqual(CloudflareAccess.setCookieValue("a=1, CF_Authorization=x.y.z; Path=/", name: "CF_Authorization"), "x.y.z")
        XCTAssertNil(CloudflareAccess.setCookieValue("XCF_Authorization=x.y.z", name: "CF_Authorization"))
        XCTAssertEqual(CloudflareAccess.setCookieValue("CF_Authorization=; Max-Age=0", name: "CF_Authorization"), "")
    }

    func testRedirectStripsCredentials() throws {
        let store = MemoryTokenStore()
        store.setToken(try AccessToken(jwt: freshJWT), for: "app.example.com")
        let access = try makeAccess(serviceToken: ServiceToken(clientID: "id", clientSecret: "sec"), store: store)
        let delegate = AccessRedirectDelegate(access: access)

        var leaked = access.authorize(URLRequest(url: appURL))
        leaked.url = URL(string: "https://elsewhere.example.net/x")!
        leaked.setValue("a=b; CF_Authorization=\(freshJWT)", forHTTPHeaderField: "Cookie")
        let next = try XCTUnwrap(delegate.redirected(leaked))
        XCTAssertNil(next.value(forHTTPHeaderField: "CF-Access-Client-Id"))
        XCTAssertNil(next.value(forHTTPHeaderField: "CF-Access-Client-Secret"))
        XCTAssertNil(next.value(forHTTPHeaderField: "cf-access-token"))
        XCTAssertEqual(next.value(forHTTPHeaderField: "Cookie"), "a=b")

        var sameSite = leaked
        sameSite.url = URL(string: "https://x.lab.example.com/y")!
        let again = try XCTUnwrap(delegate.redirected(sameSite))
        XCTAssertEqual(again.value(forHTTPHeaderField: "CF-Access-Client-Id"), "id")

        var toLogin = leaked
        toLogin.url = URL(string: "https://team.cloudflareaccess.com/cdn-cgi/access/login/app.example.com")!
        XCTAssertNil(delegate.redirected(toLogin))
    }

    func testTokenInsideSkewStillRunsLogin() async throws {
        // exp is 10 s after fixedNow: inside the 30 s skew, outside the 2 s retry skew.
        let nearJWT = makeJWT(#"{"exp":1900000010}"#)
        let store = MemoryTokenStore()
        store.setToken(try AccessToken(jwt: nearJWT), for: "app.example.com")
        let calls = Counter()
        let jwt = freshJWT
        let access = try makeAccess(store: store) { _ in
            calls.increment()
            return try AccessToken(jwt: jwt)
        }
        let server = FakeServer([loginRedirect, .init(code: 200)])
        _ = try await access.send(URLRequest(url: appURL)) { server.handle($0) }
        XCTAssertEqual(calls.value, 1)
        XCTAssertNil(server.requests[0].value(forHTTPHeaderField: "cf-access-token"))
        XCTAssertEqual(server.requests[1].value(forHTTPHeaderField: "cf-access-token"), jwt)
    }

    func testCallerServiceTokenSkipsLogin() async throws {
        let calls = Counter()
        let access = try makeAccess { _ in
            calls.increment()
            return nil
        }
        var request = URLRequest(url: appURL)
        request.setValue("mine", forHTTPHeaderField: "CF-Access-Client-Id")
        request.setValue("secret", forHTTPHeaderField: "CF-Access-Client-Secret")
        let server = FakeServer([loginRedirect])
        do {
            _ = try await access.send(request) { server.handle($0) }
            XCTFail("expected a challenge")
        } catch let e as AccessError {
            XCTAssertEqual(e.challenge.reason, .serviceTokenRejected)
        }
        XCTAssertEqual(calls.value, 0)
        XCTAssertEqual(server.requests[0].value(forHTTPHeaderField: "CF-Access-Client-Id"), "mine")
    }

    func testRelativeRedirectResolution() {
        let r = makeResponse(URL(string: "https://app.example.com/base/a")!, 302, ["Location": "b?x=1"])
        XCTAssertEqual(AccessRedirectDelegate.resolvedRedirectURL(r)?.absoluteString, "https://app.example.com/base/b?x=1")
        let abs = makeResponse(URL(string: "https://app.example.com/a")!, 302, ["Location": "https://x.example.com/"])
        XCTAssertNil(AccessRedirectDelegate.resolvedRedirectURL(abs))
    }
}
