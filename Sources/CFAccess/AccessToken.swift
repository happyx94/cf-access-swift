import Foundation

/// A Cloudflare Access application token: the JWT Access puts in the `CF_Authorization` cookie after a sign-in, or
/// that `cloudflared access token` prints.
///
/// The claims are read without checking the signature. That is on purpose: a client only needs `exp` to know when
/// to sign in again, and Cloudflare checks the token on every request. Never use these claims to make an
/// authorization decision on a server.
///
/// Printing a token never shows the JWT.
public struct AccessToken: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    /// The cookie Cloudflare Access keeps the application token in.
    public static let cookieName = "CF_Authorization"

    /// The raw token. Treat it like a password.
    public let jwt: String
    /// The `exp` claim, or nil when there is none.
    public let expiresAt: Date?
    /// The `iat` claim, or nil.
    public let issuedAt: Date?
    /// The `email` claim. Tokens from a service token sign-in have none.
    public let email: String?

    /// Wraps a JWT. It throws only when the value can't be sent as a cookie or header. A value that isn't a
    /// readable JWT is still accepted; it just has no expiry.
    public init(jwt: String) throws {
        let value = jwt.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.isEmpty { throw ConfigurationError("empty token") }
        if !headerSafe(value) || value.contains(where: { ";,\"\\".contains($0) }) {
            throw ConfigurationError("token has characters that are not allowed in a cookie value")
        }
        self.jwt = value
        let claims = Self.readClaims(value)
        expiresAt = claims.exp
        issuedAt = claims.iat
        email = claims.email
    }

    /// Whether `exp` has passed at `now`, counting `skew` early. A token without `exp` never expires here.
    public func isExpired(at now: Date = Date(), skew: TimeInterval = 0) -> Bool {
        guard let expiresAt else { return false }
        return now.addingTimeInterval(skew) >= expiresAt
    }

    /// Reads the `CF_Authorization` value out of a `Cookie` header (`a=b; CF_Authorization=...; c=d`). Nil when
    /// the cookie is missing or doesn't look like a JWT.
    public static func fromCookieHeader(_ header: String) -> AccessToken? {
        for part in header.split(separator: ";") {
            guard let eq = part.firstIndex(of: "=") else { continue }
            let name = part[..<eq].trimmingCharacters(in: .whitespaces)
            guard name == cookieName else { continue }
            var value = part[part.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            if value.hasPrefix("\"") && value.hasSuffix("\"") && value.count >= 2 {
                value = String(value.dropFirst().dropLast())
            }
            return jwtLike(value)
        }
        return nil
    }

    /// A token when `value` has the three dot-separated parts of a JWT, else nil.
    static func jwtLike(_ value: String) -> AccessToken? {
        guard value.filter({ $0 == "." }).count == 2 else { return nil }
        return try? AccessToken(jwt: value)
    }

    public var description: String {
        let exp = expiresAt.map { ISO8601DateFormatter().string(from: $0) } ?? "none"
        if let email {
            return "AccessToken(email: \(email), expires: \(exp), jwt: \(redactedMask))"
        }
        return "AccessToken(expires: \(exp), jwt: \(redactedMask))"
    }

    public var debugDescription: String { description }

    private struct Claims: Decodable {
        var exp: Double?
        var iat: Double?
        var email: String?

        enum Key: String, CodingKey { case exp, iat, email }

        init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: Key.self)
            exp = try? c.decodeIfPresent(Double.self, forKey: .exp)
            iat = try? c.decodeIfPresent(Double.self, forKey: .iat)
            email = try? c.decodeIfPresent(String.self, forKey: .email)
        }
    }

    static func readClaims(_ jwt: String) -> (exp: Date?, iat: Date?, email: String?) {
        let parts = jwt.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, let data = base64URLDecoded(String(parts[1])),
            let claims = try? JSONDecoder().decode(Claims.self, from: data)
        else { return (nil, nil, nil) }
        return (claimDate(claims.exp), claimDate(claims.iat), claims.email)
    }

    static func claimDate(_ seconds: Double?) -> Date? {
        guard let seconds, seconds.isFinite, seconds > 0, seconds <= 1e11 else { return nil }
        return Date(timeIntervalSince1970: seconds)
    }
}

func base64URLDecoded(_ value: String) -> Data? {
    var s = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while s.hasSuffix("=") { s.removeLast() }
    switch s.count % 4 {
    case 0: break
    case 2: s += "=="
    case 3: s += "="
    default: return nil
    }
    return Data(base64Encoded: s)
}
