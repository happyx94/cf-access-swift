import Foundation
import XCTest

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

@testable import CFAccess

final class DetectorTests: XCTestCase {
    let url = URL(string: "https://app.example.com/api/items")!

    func detect(_ code: Int, _ headers: [String: String], _ body: String = "", finalURL: URL? = nil) -> Challenge? {
        let r = makeResponse(finalURL ?? url, code, headers)
        return AccessDetector.challenge(for: r, body: Data(body.utf8), requestURL: url)
    }

    func testTeamDomainRedirect() {
        let c = detect(302, ["Location": "https://team.cloudflareaccess.com/cdn-cgi/access/login/app.example.com"])
        XCTAssertEqual(c?.reason, .loginRequired)
        XCTAssertEqual(c?.host, "app.example.com")
        XCTAssertEqual(c?.loginURL?.host, "team.cloudflareaccess.com")
        XCTAssertEqual(c?.isLoginFixable, true)
    }

    func testRelativeLoginRedirect() {
        let c = detect(302, ["Location": "/cdn-cgi/access/login/app.example.com?redirect_url=%2F"])
        XCTAssertEqual(c?.reason, .loginRequired)
        XCTAssertEqual(c?.loginURL?.host, "app.example.com")
    }

    func testOrdinaryRedirectIgnored() {
        XCTAssertNil(detect(302, ["Location": "https://app.example.com/login"]))
        XCTAssertNil(detect(301, [:]))
    }

    func testFollowedRedirectLandingOnLogin() {
        let login = URL(string: "https://team.cloudflareaccess.com/cdn-cgi/access/login/app.example.com")!
        let c = detect(200, ["Content-Type": "text/html"], "<html></html>", finalURL: login)
        XCTAssertEqual(c?.reason, .loginRequired)
        XCTAssertEqual(c?.loginURL, login)
    }

    func testAccess401WithAuthenticateHeader() {
        let c = detect(401, ["CF-Ray": "8a1b-SEA", "WWW-Authenticate": #"Bearer realm="cloudflare-access""#])
        XCTAssertEqual(c?.reason, .loginRequired)
        XCTAssertEqual(c?.ray, "8a1b-SEA")
    }

    func testAccess403JSON() {
        let body = #"{"aud": "abc123", "ray_id": "8a1b", "message": "Forbidden"}"#
        let c = detect(403, ["Server": "cloudflare", "Content-Type": "application/json; charset=utf-8"], body)
        XCTAssertEqual(c?.reason, .denied)
        XCTAssertEqual(c?.isLoginFixable, false)
    }

    func testAccess403HTML() {
        let body = "<html><head><TITLE>Forbidden | Cloudflare Access</TITLE></head></html>"
        let c = detect(403, ["CF-Ray": "1", "Content-Type": "text/html"], body)
        XCTAssertEqual(c?.reason, .denied)
    }

    func testOwnServer401Ignored() {
        // Through Cloudflare, but written by the origin.
        XCTAssertNil(detect(401, ["CF-Ray": "1", "Content-Type": "application/json"], #"{"error":"bad password"}"#))
        XCTAssertNil(detect(401, ["CF-Ray": "1", "WWW-Authenticate": #"Basic realm="app""#]))
        // Access markers, but not from Cloudflare's edge.
        XCTAssertNil(detect(403, ["Content-Type": "application/json"], #"{"aud":"a","ray_id":"b"}"#))
        // Only one of the two JSON keys.
        XCTAssertNil(detect(403, ["CF-Ray": "1", "Content-Type": "application/json"], #"{"aud":"a"}"#))
        XCTAssertNil(detect(200, ["CF-Ray": "1"]))
    }

    func testJSONKeyScan() {
        XCTAssertTrue(AccessDetector.hasJSONKey(#"{"aud" : 1}"#, "aud"))
        XCTAssertFalse(AccessDetector.hasJSONKey(#"{"x":"aud"}"#, "aud"))
        XCTAssertTrue(AccessDetector.hasJSONKey(#"{"x":"aud","aud":2}"#, "aud"))
    }

    func testIsLoginURL() {
        XCTAssertTrue(AccessDetector.isLoginURL(URL(string: "https://x.cloudflareaccess.org/")!))
        XCTAssertTrue(AccessDetector.isLoginURL(URL(string: "https://app.example.com/cdn-cgi/access/login/a")!))
        XCTAssertFalse(AccessDetector.isLoginURL(URL(string: "https://app.example.com/cdn-cgi/access/logout")!))
        XCTAssertFalse(AccessDetector.isLoginURL(URL(string: "https://cloudflareaccess.com.evil.com/")!))
    }

    func testChallengeDescriptionMasksQuery() {
        let c = Challenge(
            host: "app.example.com", url: URL(string: "https://app.example.com/a?token=secret")!, reason: .loginRequired,
            statusCode: 302)
        XCTAssertFalse(c.description.contains("secret"))
        XCTAssertTrue(c.description.contains("token=REDACTED"))
        XCTAssertTrue("\(AccessError(challenge: c))".contains("sign-in required for app.example.com"))
    }
}
