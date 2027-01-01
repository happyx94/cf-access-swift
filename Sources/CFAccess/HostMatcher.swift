import Foundation

/// A bad configuration value: a host pattern, a service token or an option.
public struct ConfigurationError: Error, Equatable, CustomStringConvertible {
    public let message: String

    public init(_ message: String) { self.message = message }

    public var description: String { "cfaccess: " + message }
}

/// Decides which hosts get credentials.
///
/// - `app.example.com` matches exactly that host.
/// - `*.example.com` matches any subdomain (`a.example.com`, `a.b.example.com`) but not `example.com` itself.
///
/// Matching ignores case and a trailing dot.
struct HostMatcher: Sendable {
    private var exact: Set<String> = []
    private var suffixes: [String] = []

    init(_ patterns: [String]) throws {
        for raw in patterns {
            let p = try Self.normalizePattern(raw)
            if p.hasPrefix("*.") {
                suffixes.append(String(p.dropFirst()))
            } else {
                exact.insert(p)
            }
        }
    }

    var isEmpty: Bool { exact.isEmpty && suffixes.isEmpty }

    func matches(_ host: String) -> Bool {
        let h = normalizeHost(host)
        if h.isEmpty { return false }
        if exact.contains(h) { return true }
        return suffixes.contains { h.count > $0.count && h.hasSuffix($0) }
    }

    static func normalizePattern(_ raw: String) throws -> String {
        let p = normalizeHost(raw.trimmingCharacters(in: .whitespaces))
        guard !p.isEmpty else { throw ConfigurationError("empty host pattern") }
        if p.contains(where: { "/:@?#[] ".contains($0) }) {
            throw ConfigurationError(
                "host pattern \"\(raw)\" must be a bare host name like app.example.com or *.example.com (no scheme, port or path)")
        }
        let wildcard = p.hasPrefix("*.")
        let body = wildcard ? String(p.dropFirst(2)) : p
        if body.isEmpty || body.contains("*") {
            throw ConfigurationError("host pattern \"\(raw)\": only one leading \"*.\" wildcard is supported")
        }
        if wildcard && !body.contains(".") {
            throw ConfigurationError("host pattern \"\(raw)\": a wildcard needs a domain with at least one dot")
        }
        if body.hasPrefix(".") || body.contains("..") {
            throw ConfigurationError("invalid host pattern \"\(raw)\"")
        }
        for c in body.unicodeScalars {
            let v = c.value
            let ok = c == "-" || c == "." || c == "_" || (v >= 0x61 && v <= 0x7A) || (v >= 0x30 && v <= 0x39)
            if !ok {
                throw ConfigurationError("invalid host pattern \"\(raw)\" (use the punycode xn-- form for non-ASCII names)")
            }
        }
        return p
    }
}

/// Lower case, without a trailing dot.
func normalizeHost(_ host: String) -> String {
    var h = host.lowercased()
    if h.hasSuffix(".") { h.removeLast() }
    return h
}
