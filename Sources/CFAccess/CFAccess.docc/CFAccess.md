# ``CFAccess``

Call apps behind Cloudflare Access from Swift with a service token or a signed-in user's token.

## Overview

CFAccess adds Cloudflare Access credentials to `URLRequest`s for the hosts you list, spots when Access stops a
request (a login redirect, or a 401 or 403 that Access wrote), and can run your sign-in once and retry. It keeps
credentials off other hosts, plain HTTP and redirects. It has no dependencies, builds in Swift 6 language mode and
runs on Apple platforms and Linux.

```swift
import CFAccess

let access = try CloudflareAccess(.init(
    hosts: ["notes.example.com"],
    serviceToken: ServiceToken.fromEnvironment()))
let session = access.makeSession()
let (data, _) = try await access.data(
    for: URLRequest(url: URL(string: "https://notes.example.com/api/notes")!), session: session)
```

This is an unofficial library and isn't affiliated with or endorsed by Cloudflare.
