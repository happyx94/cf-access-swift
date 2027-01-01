# Changelog

## 0.1.0

- First release: service tokens (two headers or one custom header, per host or shared), stored application tokens
  sent as `cf-access-token` or the `CF_Authorization` cookie, Access challenge detection (login redirects, Access 401
  and 403 pages), one sign-in and retry through a login handler, `CF_Authorization` capture from `Set-Cookie`, and a
  redirect delegate that keeps credentials on the hosts you list.
- Swift 6.0 or newer on macOS 13, iOS 16, tvOS 16, watchOS 9, visionOS 1, Linux and Android. No dependencies.
