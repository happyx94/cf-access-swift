import Foundation
import XCTest

@testable import CFAccess

final class ServiceTokenTests: XCTestCase {
    func testHeaderValue() {
        let t = ServiceToken(clientID: "abc.access", clientSecret: #"s3cr"et"#)
        XCTAssertEqual(t.headerValue, #"{"cf-access-client-id":"abc.access","cf-access-client-secret":"s3cr\"et"}"#)
    }

    func testDescriptionHidesSecret() {
        let t = ServiceToken(clientID: "abc.access", clientSecret: "topsecret", headerName: "Authorization")
        XCTAssertFalse(t.description.contains("topsecret"))
        XCTAssertTrue(t.description.contains(redactedMask))
        XCTAssertFalse("\(t)".contains("topsecret"))
    }

    func testFromEnvironment() {
        let t = ServiceToken.fromEnvironment(["CF_ACCESS_CLIENT_ID": " id.access ", "CF_ACCESS_CLIENT_SECRET": "sec"])
        XCTAssertEqual(t, ServiceToken(clientID: "id.access", clientSecret: "sec"))
        XCTAssertNil(ServiceToken.fromEnvironment(["CF_ACCESS_CLIENT_ID": "id"]))
        XCTAssertNil(ServiceToken.fromEnvironment(["CF_ACCESS_CLIENT_ID": "id", "CF_ACCESS_CLIENT_SECRET": "  "]))
    }

    func testValidate() {
        XCTAssertNoThrow(try ServiceToken(clientID: "a", clientSecret: "b").validate())
        XCTAssertNoThrow(try ServiceToken(clientID: "a", clientSecret: "b", headerName: "Authorization").validate())
        XCTAssertThrowsError(try ServiceToken(clientID: "", clientSecret: "b").validate())
        XCTAssertThrowsError(try ServiceToken(clientID: "a", clientSecret: "b c").validate())
        XCTAssertThrowsError(try ServiceToken(clientID: "a", clientSecret: "b", headerName: "Cookie").validate())
        XCTAssertThrowsError(try ServiceToken(clientID: "a", clientSecret: "b", headerName: "CF-Whatever").validate())
        XCTAssertThrowsError(try ServiceToken(clientID: "a", clientSecret: "b", headerName: "Bad Name").validate())
    }
}

final class AccessTokenTests: XCTestCase {
    let jwt = makeJWT(#"{"exp":2000000000,"iat":1999990000,"email":"a@example.com"}"#)

    func testClaims() throws {
        let t = try AccessToken(jwt: jwt)
        XCTAssertEqual(t.expiresAt, Date(timeIntervalSince1970: 2_000_000_000))
        XCTAssertEqual(t.issuedAt, Date(timeIntervalSince1970: 1_999_990_000))
        XCTAssertEqual(t.email, "a@example.com")
    }

    func testExpiry() throws {
        let t = try AccessToken(jwt: jwt)
        XCTAssertFalse(t.isExpired(at: Date(timeIntervalSince1970: 1_999_999_990)))
        XCTAssertTrue(t.isExpired(at: Date(timeIntervalSince1970: 1_999_999_990), skew: 30))
        XCTAssertTrue(t.isExpired(at: Date(timeIntervalSince1970: 2_000_000_000)))
    }

    func testUnreadableClaims() throws {
        let opaque = try AccessToken(jwt: "not-a-jwt")
        XCTAssertNil(opaque.expiresAt)
        XCTAssertFalse(opaque.isExpired(at: Date.distantFuture))

        let stringExp = try AccessToken(jwt: makeJWT(#"{"exp":"soon","email":"b@example.com"}"#))
        XCTAssertNil(stringExp.expiresAt)
        XCTAssertEqual(stringExp.email, "b@example.com")
    }

    func testRejectsUnsendableValues() {
        XCTAssertThrowsError(try AccessToken(jwt: ""))
        XCTAssertThrowsError(try AccessToken(jwt: "a;b"))
        XCTAssertThrowsError(try AccessToken(jwt: "a b"))
    }

    func testDescriptionHidesJWT() throws {
        let t = try AccessToken(jwt: jwt)
        XCTAssertFalse(t.description.contains(jwt))
        XCTAssertTrue(t.description.contains("a@example.com"))
        XCTAssertTrue(t.description.contains(redactedMask))
    }

    func testFromCookieHeader() {
        XCTAssertEqual(AccessToken.fromCookieHeader("a=b; CF_Authorization=\(jwt); c=d")?.jwt, jwt)
        XCTAssertEqual(AccessToken.fromCookieHeader("CF_Authorization=\"\(jwt)\"")?.jwt, jwt)
        XCTAssertNil(AccessToken.fromCookieHeader("a=b"))
        XCTAssertNil(AccessToken.fromCookieHeader("CF_Authorization=xyz"))
    }
}
