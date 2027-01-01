import Foundation

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

/// Redirect handling for sessions that carry Access credentials.
///
/// - A redirect to an Access login page is not followed, so the 3xx comes back and is reported as a challenge.
/// - On any other redirect, every credential this package can add (service token headers, `cf-access-token`, a
///   `CF_Authorization` cookie in the `Cookie` header) is removed, then added again only when the new URL is a
///   listed host. Apple's `URLSession` copies most headers to the next request, so without this a service token
///   could follow a redirect to another host.
///
/// `CloudflareAccess.makeSession(configuration:)` uses it. To use your own session, give it this delegate.
public final class AccessRedirectDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    public let access: CloudflareAccess

    public init(access: CloudflareAccess) {
        self.access = access
    }

    public func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        #if canImport(FoundationNetworking)
            // Apple platforms already resolve it this way, so leave their request alone.
            var request = request
            if let fixed = Self.resolvedRedirectURL(response), fixed != request.url { request.url = fixed }
        #endif
        completionHandler(redirected(request))
    }

    /// The target of a relative `Location`, resolved against the URL that sent the redirect as RFC 3986 says.
    /// swift-corelibs-foundation (Linux, Android) resolves it against the server root instead, which breaks a
    /// server behind a path prefix. Nil for a missing or absolute `Location`.
    static func resolvedRedirectURL(_ response: HTTPURLResponse) -> URL? {
        guard let location = response.value(forHTTPHeaderField: "Location"), !location.isEmpty, let base = response.url,
            let reference = URL(string: location), reference.scheme == nil
        else { return nil }
        return URL(string: location, relativeTo: base)?.absoluteURL
    }

    /// The request to follow, or nil to stop at the redirect.
    public func redirected(_ request: URLRequest) -> URLRequest? {
        guard let url = request.url else { return nil }
        if AccessDetector.isLoginURL(url) { return nil }
        var next = request
        for name in access.credentialHeaderNames {
            next.setValue(nil, forHTTPHeaderField: name)
        }
        if let cookie = next.value(forHTTPHeaderField: "Cookie") {
            let rest = withoutCookie(cookie, AccessToken.cookieName)
            next.setValue(rest.isEmpty ? nil : rest, forHTTPHeaderField: "Cookie")
        }
        return access.authorize(next)
    }
}
