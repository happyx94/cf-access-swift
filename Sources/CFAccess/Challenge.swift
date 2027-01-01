import Foundation

/// A Cloudflare Access answer to a request on a protected host.
public struct Challenge: Sendable, Equatable, CustomStringConvertible {
    /// Why Access stopped a request.
    public enum Reason: String, Sendable, Equatable {
        /// No usable credential. Access redirected to its login page or answered 401.
        case loginRequired = "login required"
        /// The stored token had expired and was dropped. Sign in again.
        case tokenExpired = "token expired"
        /// A service token was sent and Access still refused it (wrong, revoked or expired, or not in a Service
        /// Auth policy).
        case serviceTokenRejected = "service token rejected"
        /// Access answered 403: the identity isn't allowed by the application's policy. A stored token is kept,
        /// since signing in again as the same user won't help.
        case denied
    }

    /// The protected host, in lower case.
    public var host: String
    /// The request URL that was stopped. Opening it in a browser starts the sign-in and lands back on the app.
    public var url: URL
    /// Where Access redirected to (`https://<team>.cloudflareaccess.com/cdn-cgi/access/login/...` or
    /// `https://<host>/cdn-cgi/access/login/...`). Nil for a 401 or 403.
    public var loginURL: URL?
    public var reason: Reason
    /// The HTTP status Access answered with.
    public var statusCode: Int
    /// The `CF-Ray` header, useful when asking Cloudflare support.
    public var ray: String?

    public init(host: String, url: URL, loginURL: URL? = nil, reason: Reason, statusCode: Int, ray: String? = nil) {
        self.host = host
        self.url = url
        self.loginURL = loginURL
        self.reason = reason
        self.statusCode = statusCode
        self.ray = ray
    }

    /// Whether signing in can fix this challenge.
    public var isLoginFixable: Bool { reason == .loginRequired || reason == .tokenExpired }

    /// Describes the challenge with query values masked.
    public var description: String {
        let login = loginURL.map(redactedURL) ?? "none"
        return "Challenge(host: \(host), reason: \(reason.rawValue), status: \(statusCode), url: \(redactedURL(url)), "
            + "loginURL: \(login), ray: \(ray ?? "none"))"
    }
}

/// Thrown when Cloudflare Access stops a request. Messages never contain credentials.
public struct AccessError: Error, CustomStringConvertible {
    public var challenge: Challenge
    /// What the login handler threw, when one ran and failed.
    public var loginError: (any Error)?

    public init(challenge: Challenge, loginError: (any Error)? = nil) {
        self.challenge = challenge
        self.loginError = loginError
    }

    public var description: String {
        let c = challenge
        var msg: String
        if c.isLoginFixable {
            msg = "cfaccess: Cloudflare Access sign-in required for \(c.host) (\(c.reason.rawValue))"
        } else {
            msg = "cfaccess: Cloudflare Access denied the request to \(c.host) (\(c.reason.rawValue), HTTP \(c.statusCode))"
        }
        if let loginError {
            msg += ": sign-in failed: \(loginError)"
        }
        return msg
    }
}

/// The URL with query values and any password replaced by the mask.
public func redactedURL(_ url: URL) -> String {
    guard var c = URLComponents(url: url, resolvingAgainstBaseURL: true) else { return redactedMask }
    if c.password != nil { c.password = redactedMask }
    if let items = c.queryItems, !items.isEmpty {
        c.queryItems = items.map { URLQueryItem(name: $0.name, value: redactedMask) }
    }
    c.fragment = nil
    return c.string ?? redactedMask
}
