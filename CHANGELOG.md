# Changelog

## Unreleased

- First version: service tokens (two headers or one custom header, per host or shared), stored application tokens
  sent as `cf-access-token` or the `CF_Authorization` cookie, Access challenge detection (login redirects, Access 401
  and 403 pages), one sign-in and retry through a login handler, `CF_Authorization` capture from `Set-Cookie`, and a
  redirect delegate that keeps credentials on the hosts you list.
