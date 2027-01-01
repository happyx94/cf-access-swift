import Foundation

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

/// Adds Cloudflare Access credentials to requests for the hosts you list and turns Access challenges into errors.
///
/// ```swift
/// let access = try CloudflareAccess(.init(
///     hosts: ["notes.example.com"],
///     serviceToken: ServiceToken.fromEnvironment()))
/// let session = access.makeSession()
/// let (data, response) = try await access.data(for: URLRequest(url: url), session: session)
/// ```
///
/// It is safe to share between tasks.
public final class CloudflareAccess: Sendable, CustomStringConvertible {
    /// Header the service token's client ID goes in.
    public static let clientIDHeader = "CF-Access-Client-Id"
    /// Header the service token's client secret goes in.
    public static let clientSecretHeader = "CF-Access-Client-Secret"
    /// Header the application token goes in. `cloudflared` sends it this way.
    public static let tokenHeader = "cf-access-token"

    /// Where the stored application token goes on a request.
    public enum Placement: Sendable {
        /// A `cf-access-token` header, like `cloudflared`. The default, because a cookie store can't overwrite it.
        case header
        /// `CF_Authorization=<jwt>` in the `Cookie` header, like a browser.
        case cookie
    }

    /// Runs a sign-in when a request hits a challenge that signing in can fix. Return the new token and it is
    /// stored for the challenge's host, then the request is retried once. Return nil if you stored it in the token
    /// store yourself. Throw to give up.
    ///
    /// Sign-ins for the same host are shared: requests that hit the challenge while one runs wait for it. The
    /// sign-in runs in its own task, so cancelling a waiting request doesn't cancel it.
    public typealias LoginHandler = @Sendable (Challenge) async throws -> AccessToken?

    /// A host pattern and the service token to send it.
    public struct HostServiceToken: Sendable, Equatable {
        /// `app.example.com` or `*.example.com`.
        public var host: String
        public var token: ServiceToken

        public init(host: String, token: ServiceToken) {
            self.host = host
            self.token = token
        }
    }

    /// Settings. Only hosts in `hosts` or `serviceTokens` get credentials; at least one is required.
    public struct Configuration: Sendable {
        /// Hosts behind Cloudflare Access: `app.example.com` or `*.example.com`. Matching ignores case. Don't use a
        /// wildcard on a domain other people can also host on (`*.pages.dev`, `*.workers.dev`, `*.github.io`):
        /// every site there would get your credentials.
        public var hosts: [String]
        /// Sent to every listed host that has no entry in `serviceTokens`. When a service token is sent and Access
        /// still answers with a challenge, the reason is service token rejected and the login handler doesn't run.
        public var serviceToken: ServiceToken?
        /// Sends a token to the matching host. The first match wins. Each host is also added to the protected set.
        public var serviceTokens: [HostServiceToken]
        /// Holds sign-in tokens per host.
        public var store: any TokenStore
        /// Where the stored token goes.
        public var placement: Placement
        /// Runs a sign-in and lets the request retry once. Optional.
        public var login: LoginHandler?
        /// Also sends credentials over plain `http://`. Only for tests and trusted local networks.
        public var allowInsecureHTTP: Bool
        /// Stops `CF_Authorization` cookies that Access sets in responses from being saved to the store.
        public var ignoreSetCookie: Bool
        /// Stored tokens this close to `exp` (in seconds) are not sent. Must not be negative.
        public var expirySkew: TimeInterval
        /// The clock, for tests.
        public var now: @Sendable () -> Date

        public init(
            hosts: [String] = [], serviceToken: ServiceToken? = nil, serviceTokens: [HostServiceToken] = [],
            store: any TokenStore = MemoryTokenStore(), placement: Placement = .header, login: LoginHandler? = nil,
            allowInsecureHTTP: Bool = false, ignoreSetCookie: Bool = false, expirySkew: TimeInterval = 30,
            now: @escaping @Sendable () -> Date = { Date() }
        ) {
            self.hosts = hosts
            self.serviceToken = serviceToken
            self.serviceTokens = serviceTokens
            self.store = store
            self.placement = placement
            self.login = login
            self.allowInsecureHTTP = allowInsecureHTTP
            self.ignoreSetCookie = ignoreSetCookie
            self.expirySkew = expirySkew
            self.now = now
        }
    }

    struct Rule: Sendable {
        var hosts: HostMatcher
        var token: ServiceToken
    }

    /// Stored tokens this close to `exp` leave the store, and a retry after a sign-in still sends a token this
    /// close, since a login handler such as `cloudflared` may have nothing newer.
    static let maxRetrySkew: TimeInterval = 2

    let hosts: HostMatcher
    let rules: [Rule]
    let defaultServiceToken: ServiceToken?
    let extraHeaderNames: [String]
    public let store: any TokenStore
    let placement: Placement
    let login: LoginHandler?
    let allowInsecureHTTP: Bool
    let captureCookies: Bool
    let skew: TimeInterval
    let retrySkew: TimeInterval
    let now: @Sendable () -> Date
    let gate = LoginGate()

    /// Checks the configuration.
    public init(_ configuration: Configuration) throws {
        var patterns = configuration.hosts
        var rules: [Rule] = []
        for entry in configuration.serviceTokens {
            do {
                try entry.token.validate()
            } catch let error as ConfigurationError {
                throw ConfigurationError(error.message + " (host \(entry.host))")
            }
            rules.append(Rule(hosts: try HostMatcher([entry.host]), token: entry.token))
            patterns.append(entry.host)
        }
        let hosts = try HostMatcher(patterns)
        if hosts.isEmpty {
            throw ConfigurationError("no protected hosts: set hosts or serviceTokens")
        }
        try configuration.serviceToken?.validate()
        if !(configuration.expirySkew >= 0) {
            throw ConfigurationError("expirySkew must not be negative")
        }
        self.hosts = hosts
        self.rules = rules
        defaultServiceToken = configuration.serviceToken
        var names: [String] = []
        for t in rules.map(\.token) + [configuration.serviceToken].compactMap({ $0 }) {
            if let n = t.headerName, !names.contains(where: { $0.lowercased() == n.lowercased() }) { names.append(n) }
        }
        extraHeaderNames = names
        store = configuration.store
        placement = configuration.placement
        login = configuration.login
        allowInsecureHTTP = configuration.allowInsecureHTTP
        captureCookies = !configuration.ignoreSetCookie
        skew = configuration.expirySkew
        retrySkew = min(configuration.expirySkew, Self.maxRetrySkew)
        now = configuration.now
    }

    /// Whether requests to `url` get credentials: a listed host, over HTTPS (or WSS) unless `allowInsecureHTTP`.
    public func applies(to url: URL) -> Bool {
        let scheme = (url.scheme ?? "").lowercased()
        let secure = scheme == "https" || scheme == "wss"
        let plain = scheme == "http" || scheme == "ws"
        guard secure || (allowInsecureHTTP && plain), let host = url.host else { return false }
        return hosts.matches(host)
    }

    /// Forgets the stored token for `host`.
    public func signOut(host: String) {
        store.removeToken(for: normalizeHost(host))
    }

    /// A copy of `request` with credentials added, for clients this package can't wrap (a WebSocket task, a media
    /// player, a download tool). Unchanged when `applies(to:)` is false. Once handed out, keeping these headers
    /// away from other hosts is up to that client.
    public func authorize(_ request: URLRequest) -> URLRequest {
        prepare(request, retryToken: nil).request
    }

    /// Sends `request` through `session` with credentials. An Access challenge is thrown as `AccessError`, after
    /// one sign-in and retry when a login handler is set and can help.
    ///
    /// Use a session from `makeSession(configuration:)`, so login redirects come back as challenges and nothing
    /// this package added follows a redirect to another host.
    public func data(
        for request: URLRequest, session: URLSession, isolation: isolated (any Actor)? = #isolation
    ) async throws -> (Data, HTTPURLResponse) {
        try await send(request, isolation: isolation) { try await session.accessFetch($0) }
    }

    /// A session whose redirects are handled by `AccessRedirectDelegate`.
    public func makeSession(configuration: URLSessionConfiguration = .default) -> URLSession {
        URLSession(configuration: configuration, delegate: AccessRedirectDelegate(access: self), delegateQueue: nil)
    }

    /// The request flow with your own transport, for HTTP stacks other than `URLSession`. The transport must not
    /// follow redirects to Access login pages.
    public func send(
        _ request: URLRequest, isolation: isolated (any Actor)? = #isolation,
        transport: (URLRequest) async throws -> (Data, HTTPURLResponse)
    ) async throws -> (Data, HTTPURLResponse) {
        guard let url = request.url, applies(to: url) else { return try await transport(request) }
        let first = prepare(request, retryToken: nil)
        let (data, response) = try await transport(first.request)
        captureCookie(response, url: response.url ?? url, host: first.host)
        guard let raw = AccessDetector.challenge(for: response, body: data, requestURL: url) else {
            return (data, response)
        }
        let challenge = refine(raw, first)
        if challenge.isLoginFixable, let sent = first.sentToken { removeIfSame(first.host, sent) }
        guard challenge.isLoginFixable, !first.sentService, let login = self.login else {
            throw AccessError(challenge: challenge)
        }
        // A streamed body can't be sent twice.
        guard request.httpBodyStream == nil else { throw AccessError(challenge: challenge) }

        var retryToken: AccessToken?
        if let current = store.token(for: first.host), current.jwt != (first.sentToken ?? first.withheldToken)?.jwt,
            !current.isExpired(at: now(), skew: retrySkew)
        {
            // Another request already signed in.
            retryToken = current
        } else {
            do {
                let host = first.host
                let store = self.store
                retryToken = try await gate.run(host: host) {
                    let token = try await login(challenge)
                    if let token { store.setToken(token, for: host) }
                    return token
                }
            } catch {
                throw AccessError(challenge: challenge, loginError: error)
            }
            if retryToken == nil { retryToken = store.token(for: first.host) }
        }

        let second = prepare(request, retryToken: retryToken)
        let (data2, response2) = try await transport(second.request)
        captureCookie(response2, url: response2.url ?? url, host: second.host)
        if let raw2 = AccessDetector.challenge(for: response2, body: data2, requestURL: url) {
            let challenge2 = refine(raw2, second)
            if challenge2.isLoginFixable, let sent = second.sentToken { removeIfSame(second.host, sent) }
            throw AccessError(challenge: challenge2)
        }
        return (data2, response2)
    }

    public var description: String {
        let st = defaultServiceToken != nil || !rules.isEmpty ? "configured" : "none"
        return "CloudflareAccess(serviceTokens: \(st), login: \(login != nil))"
    }

    // MARK: - Internals

    struct Prepared {
        var request: URLRequest
        var host: String
        var sentService = false
        var sentToken: AccessToken?
        var droppedExpired = false
        /// A stored token inside expirySkew that was kept but not sent.
        var withheldToken: AccessToken?
    }

    func serviceToken(for host: String) -> ServiceToken? {
        for rule in rules where rule.hosts.matches(host) { return rule.token }
        return defaultServiceToken
    }

    /// Every header name a service token or application token from this package can use.
    var credentialHeaderNames: [String] {
        [Self.clientIDHeader, Self.clientSecretHeader, Self.tokenHeader] + extraHeaderNames
    }

    func prepare(_ request: URLRequest, retryToken: AccessToken?) -> Prepared {
        var r = request
        let host = normalizeHost(request.url?.host ?? "")
        var p = Prepared(request: request, host: host)
        guard let url = request.url, applies(to: url) else { return p }
        if r.value(forHTTPHeaderField: Self.clientIDHeader) == nil,
            r.value(forHTTPHeaderField: Self.clientSecretHeader) == nil, let tok = serviceToken(for: host)
        {
            if let name = tok.headerName {
                if let existing = r.value(forHTTPHeaderField: name) {
                    // The caller sent their own single-header service token.
                    if existing.lowercased().contains("cf-access-client-id") { p.sentService = true }
                } else {
                    r.setValue(tok.headerValue, forHTTPHeaderField: name)
                    p.sentService = true
                }
            } else {
                r.setValue(tok.clientID, forHTTPHeaderField: Self.clientIDHeader)
                r.setValue(tok.clientSecret, forHTTPHeaderField: Self.clientSecretHeader)
                p.sentService = true
            }
        } else if r.value(forHTTPHeaderField: Self.clientIDHeader) != nil
            || r.value(forHTTPHeaderField: Self.clientSecretHeader) != nil
        {
            // The caller sent their own service token.
            p.sentService = true
        }
        if let t = retryToken ?? store.token(for: host) {
            let current = now()
            if t.isExpired(at: current, skew: retrySkew) {
                removeIfSame(host, t)
                p.droppedExpired = true
            } else if retryToken == nil && t.isExpired(at: current, skew: skew) {
                // Inside expirySkew: not sent, but kept for the retry after a sign-in.
                p.droppedExpired = true
                p.withheldToken = t
            } else if attach(&r, t, force: retryToken != nil) {
                p.sentToken = t
            }
        }
        p.request = r
        return p
    }

    func attach(_ r: inout URLRequest, _ t: AccessToken, force: Bool) -> Bool {
        switch placement {
        case .cookie:
            var existing = r.value(forHTTPHeaderField: "Cookie") ?? ""
            if AccessToken.fromCookieHeader(existing) != nil {
                if !force { return false }
                existing = withoutCookie(existing, AccessToken.cookieName)
            }
            var cookie = AccessToken.cookieName + "=" + t.jwt
            if !existing.trimmingCharacters(in: .whitespaces).isEmpty { cookie = existing + "; " + cookie }
            r.setValue(cookie, forHTTPHeaderField: "Cookie")
        case .header:
            if r.value(forHTTPHeaderField: Self.tokenHeader) != nil && !force { return false }
            r.setValue(t.jwt, forHTTPHeaderField: Self.tokenHeader)
        }
        return true
    }

    func refine(_ c: Challenge, _ p: Prepared) -> Challenge {
        var c = c
        if c.reason == .loginRequired {
            if p.sentService {
                c.reason = .serviceTokenRejected
            } else if p.sentToken == nil && p.droppedExpired {
                c.reason = .tokenExpired
            }
        }
        return c
    }

    func removeIfSame(_ host: String, _ t: AccessToken) {
        if store.token(for: host)?.jwt == t.jwt { store.removeToken(for: host) }
    }

    /// Saves a `CF_Authorization` cookie Access set, or removes the stored token when Access cleared it. Only a
    /// response that came from the request's own host (after any redirects) counts.
    func captureCookie(_ response: HTTPURLResponse, url: URL, host: String) {
        guard captureCookies, applies(to: url), normalizeHost(url.host ?? "") == host, let header = response.value(forHTTPHeaderField: "Set-Cookie"),
            let value = Self.setCookieValue(header, name: AccessToken.cookieName)
        else { return }
        if value.isEmpty {
            store.removeToken(for: host)
        } else if let t = AccessToken.jwtLike(value) {
            if t.isExpired(at: now(), skew: 0) {
                store.removeToken(for: host)
            } else {
                store.setToken(t, for: host)
            }
        }
    }

    /// The value of cookie `name` in a `Set-Cookie` header, which may hold several cookies joined by commas. Nil
    /// when it isn't there.
    static func setCookieValue(_ header: String, name: String) -> String? {
        var search = header[...]
        while let r = search.range(of: name + "=") {
            let before = header[header.startIndex..<r.lowerBound].last
            if before == nil || before == " " || before == "," {
                let value = header[r.upperBound...].prefix(while: { $0 != ";" && $0 != "," })
                var v = value.trimmingCharacters(in: .whitespaces)
                if v.hasPrefix("\"") && v.hasSuffix("\"") && v.count >= 2 { v = String(v.dropFirst().dropLast()) }
                return v
            }
            search = header[r.upperBound...]
        }
        return nil
    }
}

func withoutCookie(_ header: String, _ name: String) -> String {
    header.split(separator: ";").compactMap { part -> String? in
        let trimmed = part.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty { return nil }
        let n = trimmed.split(separator: "=", maxSplits: 1).first.map { String($0) } ?? trimmed
        return n.trimmingCharacters(in: .whitespaces) == name ? nil : trimmed
    }.joined(separator: "; ")
}

/// Shares one sign-in per host between requests that hit the challenge at the same time.
actor LoginGate {
    private var running: [String: Task<AccessToken?, any Error>] = [:]

    func run(host: String, _ body: @escaping @Sendable () async throws -> AccessToken?) async throws -> AccessToken? {
        if let task = running[host] { return try await task.value }
        let task = Task { try await body() }
        running[host] = task
        defer { running[host] = nil }
        return try await task.value
    }
}
