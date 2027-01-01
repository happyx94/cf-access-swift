# cf-access-swift

[![CI](https://github.com/happyx94/cf-access-swift/actions/workflows/ci.yml/badge.svg)](https://github.com/happyx94/cf-access-swift/actions/workflows/ci.yml)
[![Swift versions](https://img.shields.io/endpoint?url=https%3A%2F%2Fswiftpackageindex.com%2Fapi%2Fpackages%2Fhappyx94%2Fcf-access-swift%2Fbadge%3Ftype%3Dswift-versions)](https://swiftpackageindex.com/happyx94/cf-access-swift)
[![Platforms](https://img.shields.io/endpoint?url=https%3A%2F%2Fswiftpackageindex.com%2Fapi%2Fpackages%2Fhappyx94%2Fcf-access-swift%2Fbadge%3Ftype%3Dplatforms)](https://swiftpackageindex.com/happyx94/cf-access-swift)

Swift client support for apps behind [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/).

Point `URLSession` at an app behind Access and you get a 302 to a login page, then an HTML page where you expected JSON. Lots of iOS and macOS apps for self-hosted servers end up hand-writing the `CF-Access-Client-Id` headers for this, usually without thinking about redirects or expiry. This package does it once:

- service tokens go only to the hosts you list, over HTTPS
- a sign-in token (`cf-access-token` header or `CF_Authorization` cookie) is reused and dropped when it expires
- an Access challenge comes back as an `AccessError` you can check, instead of a login page
- a sign-in can run once (for example a web view login) and the request is retried
- redirects never carry these credentials to another host

No dependencies, Swift 6 language mode, Apple platforms, Linux and Android. It is the Swift counterpart of [go-cf-access](https://github.com/happyx94/go-cf-access) and [okhttp-cf-access](https://github.com/happyx94/okhttp-cf-access). Not affiliated with Cloudflare.

## Install

```swift
.package(url: "https://github.com/happyx94/cf-access-swift.git", from: "0.1.0"),
```

Then add `.product(name: "CFAccess", package: "cf-access-swift")` to your target. Needs Swift 6.0 or newer, macOS 13, iOS 16, tvOS 16, watchOS 9, visionOS 1, Linux or Android.

## Service token

```swift
import CFAccess

let access = try CloudflareAccess(.init(
    hosts: ["notes.example.com", "*.lab.example.com"],
    serviceToken: ServiceToken(clientID: id, clientSecret: secret)))  // or ServiceToken.fromEnvironment()
let session = access.makeSession()

do {
    let (data, response) = try await access.data(
        for: URLRequest(url: URL(string: "https://notes.example.com/api/notes")!), session: session)
} catch let error as AccessError where error.challenge.reason == .serviceTokenRejected {
    // Access refused the token. Check the app has a Service Auth policy that includes it.
}
```

Different hosts can get different tokens with `serviceTokens:`. The first matching entry wins.

### One header instead of two

An Access application can read the service token from one header (`read_service_tokens_from_header`, for example `Authorization`). Set `headerName` on the token to the same name and requests carry `Authorization: {"cf-access-client-id":"...","cf-access-client-secret":"..."}` instead of the two `CF-Access-Client-*` headers. If the request already has that header, it is left alone. Names Cloudflare or the HTTP stack own (`Proxy-*`, `Sec-*`, `Cf-*`, `Cookie`, `Host` and a few others) are refused.

## Signed-in users

For people rather than machines, Access issues an application token after a browser sign-in. Give the client a login handler and it runs when Access asks for a sign-in, then the request is retried once:

```swift
let access = try CloudflareAccess(.init(
    hosts: ["photos.example.com"],
    store: myKeychainStore,  // any TokenStore; MemoryTokenStore is the default
    login: { challenge in
        // Open challenge.url in a web view or ASWebAuthenticationSession, then read the
        // CF_Authorization cookie for challenge.host once the user is back on the app.
        let jwt = try await signIn(at: challenge.url, host: challenge.host)
        return try AccessToken(jwt: jwt)
    }))
```

Requests that hit the challenge while a sign-in runs wait for it instead of starting another. The handler doesn't run when a service token was sent (the reason is then `.serviceTokenRejected`) or when Access answered 403 (`.denied`: the user is signed in but the policy says no).

The stored token goes in the `cf-access-token` header, like `cloudflared`. Use `placement: .cookie` to send `CF_Authorization` in the `Cookie` header instead. Tokens within 30 seconds of `exp` aren't sent (`expirySkew`). `CF_Authorization` cookies Access sets in a response are saved to the store, unless you turn on `ignoreSetCookie`.

Claims are read from the JWT without checking its signature. That is fine for a client deciding when to sign in again, since Cloudflare checks the token on every request. Don't use them for authorization on a server.

## How a challenge is detected

- A 3xx to `*.cloudflareaccess.com` or a `/cdn-cgi/access/login` path: login required.
- A 401 or 403 from Cloudflare's edge (`CF-Ray` or `Server: cloudflare`) that Access wrote: a `WWW-Authenticate` header naming Cloudflare Access, an HTML page titled "Cloudflare Access", or JSON with both `ray_id` and `aud`. A 401 is login required, a 403 is denied.

Your own server's 401 and 403 pass through untouched, even behind Cloudflare.

## Other clients

`access.authorize(request)` returns a copy of the request with credentials, for a `URLSessionWebSocketTask`, AVPlayer or anything else you can't route through `data(for:session:)`. After that, keeping the headers off other hosts is up to that client.

`access.send(request) { request in ... }` runs the whole flow over your own transport, for HTTP stacks other than `URLSession`. The transport must not follow redirects to Access login pages.

If you use your own `URLSession`, give it an `AccessRedirectDelegate(access:)`. It stops at login redirects and strips every credential this package adds before following any other redirect, then adds them back only for listed hosts. `URLSession` would otherwise copy the headers to the new host.

## Security notes

- Don't list a wildcard on a domain other people can host on (`*.pages.dev`, `*.workers.dev`, `*.github.io`).
- `ServiceToken`, `AccessToken`, `Challenge` and `AccessError` print without secrets or query values.
- `allowInsecureHTTP` is for tests and trusted local networks only.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
