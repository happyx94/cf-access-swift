import Foundation

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

/// Decides whether a response is a Cloudflare Access challenge.
public enum AccessDetector {
    /// How much of the body is read when looking for Access markers.
    static let peekBytes = 16 << 10

    /// The default rules:
    ///
    /// - A 3xx whose `Location` points at `*.cloudflareaccess.com` (or `.org`) or at a `/cdn-cgi/access/login`
    ///   path is a login redirect. This is the check `cloudflared` itself makes.
    /// - A response that ended up on such a login page (a session that followed the redirect) is a login redirect
    ///   too.
    /// - A 401 or 403 counts only when it came from Cloudflare's edge (a `CF-Ray` header or `Server: cloudflare`)
    ///   and looks like Access wrote it: a `WWW-Authenticate` header naming cloudflare-access or
    ///   cloudflareaccess.com, an HTML page titled "Cloudflare Access", a JSON body with both `ray_id` and `aud`,
    ///   or a cloudflare-access-protected-resource metadata URL.
    ///
    /// An Access 401 means a missing or invalid token (login required), and an Access 403 means the policy said no
    /// (denied). Anything else, including your own server's 401 or 403 passed through Cloudflare, is left alone.
    public static func challenge(for response: HTTPURLResponse, body: Data, requestURL: URL) -> Challenge? {
        let host = normalizeHost(requestURL.host ?? "")
        let code = response.statusCode
        let ray = response.value(forHTTPHeaderField: "CF-Ray")
        if (300...399).contains(code) {
            guard let location = response.value(forHTTPHeaderField: "Location"), !location.isEmpty,
                let target = URL(string: location, relativeTo: requestURL)?.absoluteURL, isLoginURL(target)
            else { return nil }
            return Challenge(host: host, url: requestURL, loginURL: target, reason: .loginRequired, statusCode: code, ray: ray)
        }
        if let finalURL = response.url, finalURL != requestURL, isLoginURL(finalURL) {
            return Challenge(host: host, url: requestURL, loginURL: finalURL, reason: .loginRequired, statusCode: code, ray: ray)
        }
        if (code == 401 || code == 403) && isAccessResponse(response, body: body) {
            return Challenge(
                host: host, url: requestURL, reason: code == 401 ? .loginRequired : .denied, statusCode: code, ray: ray)
        }
        return nil
    }

    /// Whether `url` is a Cloudflare Access login page: `https://<team>.cloudflareaccess.com/...` (or `.org`) or
    /// any `/cdn-cgi/access/login` path.
    public static func isLoginURL(_ url: URL) -> Bool {
        let h = normalizeHost(url.host ?? "")
        if h.hasSuffix(".cloudflareaccess.com") || h.hasSuffix(".cloudflareaccess.org") { return true }
        let path = URLComponents(url: url, resolvingAgainstBaseURL: true)?.percentEncodedPath ?? url.path
        return path.hasPrefix("/cdn-cgi/access/login")
    }

    /// Whether a 401 or 403 was written by Cloudflare Access rather than passed through from your server.
    public static func isAccessResponse(_ response: HTTPURLResponse, body: Data) -> Bool {
        let server = response.value(forHTTPHeaderField: "Server") ?? ""
        if response.value(forHTTPHeaderField: "CF-Ray") == nil && server.lowercased() != "cloudflare" {
            return false
        }
        if let auth = response.value(forHTTPHeaderField: "WWW-Authenticate")?.lowercased(),
            auth.contains("cloudflare-access") || auth.contains("cloudflareaccess.com")
        {
            return true
        }
        let type = (response.value(forHTTPHeaderField: "Content-Type") ?? "")
            .split(separator: ";").first.map { $0.trimmingCharacters(in: .whitespaces).lowercased() } ?? ""
        let isJSON = type == "application/json" || type.hasSuffix("+json")
        let isHTML = type == "text/html" || type == "application/xhtml+xml"
        guard isJSON || isHTML, !body.isEmpty else { return false }
        let snippet = String(decoding: body.prefix(peekBytes), as: UTF8.self)
        if isJSON {
            return (hasJSONKey(snippet, "ray_id") && hasJSONKey(snippet, "aud"))
                || snippet.contains("cloudflare-access-protected-resource")
        }
        guard let title = htmlTitle(snippet) else { return false }
        return title.lowercased().contains("cloudflare access")
    }

    /// Whether `"key"` appears followed by optional whitespace and a colon.
    static func hasJSONKey(_ text: String, _ key: String) -> Bool {
        let needle = "\"" + key + "\""
        var search = text[...]
        while let r = search.range(of: needle) {
            let rest = search[r.upperBound...].drop(while: { $0 == " " || $0 == "\t" || $0 == "\n" || $0 == "\r" })
            if rest.first == ":" { return true }
            search = search[r.upperBound...]
        }
        return false
    }

    /// The text of the first `<title>` element, if any.
    static func htmlTitle(_ html: String) -> String? {
        guard let open = html.range(of: "<title", options: .caseInsensitive),
            let close = html[open.upperBound...].range(of: ">"),
            let end = html[close.upperBound...].range(of: "</title>", options: .caseInsensitive)
        else { return nil }
        return String(html[close.upperBound..<end.lowerBound])
    }
}
