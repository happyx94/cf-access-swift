import Foundation

/// A Cloudflare Access service token: a client ID and secret made under Zero Trust, Access, Service auth.
///
/// Printing a token never shows the secret.
public struct ServiceToken: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    /// Environment variable `fromEnvironment` reads the client ID from.
    public static let clientIDVariable = "CF_ACCESS_CLIENT_ID"
    /// Environment variable `fromEnvironment` reads the client secret from.
    public static let clientSecretVariable = "CF_ACCESS_CLIENT_SECRET"

    public var clientID: String
    public var clientSecret: String
    /// When set, the token goes in this one header instead of the two `CF-Access-Client-*` headers, as
    /// `{"cf-access-client-id":"...","cf-access-client-secret":"..."}`. Use it when the Access application has
    /// `read_service_tokens_from_header` set to the same name, for example `Authorization`. If a request already
    /// has this header, it is left alone and no service token is sent.
    public var headerName: String?

    public init(clientID: String, clientSecret: String, headerName: String? = nil) {
        self.clientID = clientID
        self.clientSecret = clientSecret
        self.headerName = headerName
    }

    /// Reads `CF_ACCESS_CLIENT_ID` and `CF_ACCESS_CLIENT_SECRET`. Nil when either is missing or blank.
    public static func fromEnvironment(_ environment: [String: String] = ProcessInfo.processInfo.environment)
        -> ServiceToken?
    {
        let id = (environment[clientIDVariable] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let secret = (environment[clientSecretVariable] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if id.isEmpty || secret.isEmpty { return nil }
        return ServiceToken(clientID: id, clientSecret: secret)
    }

    /// The value sent when `headerName` is set.
    public var headerValue: String {
        "{\"cf-access-client-id\":\"\(jsonEscaped(clientID))\",\"cf-access-client-secret\":\"\(jsonEscaped(clientSecret))\"}"
    }

    /// Throws when the token can't be sent: an empty or non-printable ID or secret, or a `headerName` that isn't a
    /// valid header name or is one Cloudflare or the HTTP stack owns.
    public func validate() throws {
        if clientID.isEmpty || clientSecret.isEmpty {
            throw ConfigurationError("service token needs both a client ID and a client secret")
        }
        if !headerSafe(clientID) {
            throw ConfigurationError("service token client ID has characters that are not allowed in an HTTP header")
        }
        if !headerSafe(clientSecret) {
            throw ConfigurationError("service token client secret has characters that are not allowed in an HTTP header")
        }
        if let name = headerName {
            if !validHeaderName(name) {
                throw ConfigurationError("service token headerName is not a valid header name")
            }
            let lower = name.lowercased()
            if Self.reservedHeaders.contains(lower) || ["proxy-", "sec-", "cf-"].contains(where: { lower.hasPrefix($0) }) {
                throw ConfigurationError("service token can't be sent in the \(name) header")
            }
        }
    }

    static let reservedHeaders: Set<String> = [
        "cookie", "set-cookie", "host", "connection", "content-length", "transfer-encoding", "keep-alive", "te",
        "trailer", "upgrade", "expect", "origin", "referer",
    ]

    public var description: String {
        if let headerName {
            return "ServiceToken(clientID: \(clientID), clientSecret: \(redactedMask), headerName: \(headerName))"
        }
        return "ServiceToken(clientID: \(clientID), clientSecret: \(redactedMask))"
    }

    public var debugDescription: String { description }
}

/// What this package prints in place of a secret.
public let redactedMask = "REDACTED"

/// Printable ASCII with no spaces, as Cloudflare's credentials are.
func headerSafe(_ value: String) -> Bool {
    !value.isEmpty && value.utf8.allSatisfy { $0 >= 0x21 && $0 <= 0x7E }
}

func validHeaderName(_ name: String) -> Bool {
    let extra = Set("!#$%&'*+-.^_`|~".utf8)
    return !name.isEmpty
        && name.utf8.allSatisfy { b in
            (b >= 0x61 && b <= 0x7A) || (b >= 0x41 && b <= 0x5A) || (b >= 0x30 && b <= 0x39) || extra.contains(b)
        }
}

/// Escapes a header-safe value for a JSON string. Only `"` and `\` need it, since header-safe values have no
/// control characters.
func jsonEscaped(_ value: String) -> String {
    value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
}
