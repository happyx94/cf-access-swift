import XCTest

@testable import CFAccess

final class HostMatcherTests: XCTestCase {
    func testExactAndWildcard() throws {
        let m = try HostMatcher(["app.example.com", "*.lab.example.com"])
        XCTAssertTrue(m.matches("app.example.com"))
        XCTAssertTrue(m.matches("APP.Example.com."))
        XCTAssertTrue(m.matches("x.lab.example.com"))
        XCTAssertTrue(m.matches("a.b.lab.example.com"))
        XCTAssertFalse(m.matches("lab.example.com"))
        XCTAssertFalse(m.matches("example.com"))
        XCTAssertFalse(m.matches("app.example.com.evil.com"))
        XCTAssertFalse(m.matches(""))
    }

    func testInvalidPatterns() {
        for p in ["", "  ", "https://a.com", "a.com:443", "a.com/path", "*.com", "*.*.a.com", "a..com", "\u{00E4}.com"] {
            XCTAssertThrowsError(try HostMatcher([p]), "pattern \(p)")
        }
    }
}
