# CasaOS-UserService v0.4.18 (Phase 1 security release, based on v0.4.8)

## What changed
- Built with Go 1.26.12; `go` directive is now 1.26.0 (required by kin-openapi v0.149.0).
- Dependencies raised so govulncheck reports nothing (before: 22 reachable, 24 package-level, 27 module-level).
  Main bumps: echo v4.10.2 -> v4.16.6, new echo-jwt/v4 v4.4.0 (+ jwt/v5), kin-openapi v0.117.0 -> v0.149.0,
  x/net v0.17.0 -> v0.65.0, x/crypto v0.14.0 -> v0.62.0, x/text, x/sys, x/time, protobuf, golang-jwt/jwt/v4 v4.5.2.
  CasaOS-Common stays at v0.4.8-alpha12. gorm and the sqlite driver are unchanged, so the DB format is untouched.
- Echo >= 4.16 no longer reads X-Forwarded-For in `RealIP()` unless `e.IPExtractor` is set. The v2 router skips JWT for
  loopback callers, so `route/v2.go` now sets `ExtractIPFromXFFHeader(TrustLinkLocal(false), TrustPrivateNet(false))`
  and uses echo-jwt (`echo_middleware.JWT*` was removed from Echo). Regression tests: `route/v2_test.go`.
  v1 (gin) has no loopback skipper: its JWT is always enforced, and no handler uses ClientIP.
- The message bus client is generated from the MessageBus v0.4.4-3-alpha2 openapi (was `main`, which moves).
- Upstream workflows renamed `*.yml.disabled`; `release-craig.yml` builds and uploads the tarball.
- Behaviour is otherwise unchanged. One visible difference: a tokenless/invalid request to a v2 route returns 401 with
  the echo-jwt message ("invalid or expired jwt") instead of "Unauthorized". Status code is the same.

## Reported, NOT fixed (out of scope for Phase 1)
- Login rate limiter is one global limiter (5 burst, 1/min refill), not per client: anyone can lock everybody out of login.
- Login returns different errors for unknown user and wrong password? Both use USER_NOT_EXIST_OR_PWD_INVALID, but the
  unknown-user path skips the MD5 compare, so timing differs. (Register reports USER_EXIST for taken names.)
- Passwords are stored as unsalted MD5.
- Register "key": it is handed out by the unauthenticated `GET /v1/users/status` for anyone while no user exists, held in
  memory only, and is the sole gate to creating the first admin. `UserRegisterHash` is a plain map shared by handlers
  without a lock (data race).
- `EventListen` (route/event_listen.go): after a websocket read error it keeps going with `n == 0`, and `*event.Uuid`
  is dereferenced when the event has no uuid, which panics (nil pointer). It also retries the connection only 1000 times.
- `PutUserAvatar` calls `log.Fatal` on a bad image, which kills the whole service.
- The JWT key pair is generated in memory at every start, so all tokens become invalid after a restart (existing design).

## Not verified / known limits
- Tarball is not UPX-compressed (8.4 MB vs 5.4 MB upstream). Optional.
- `migration.list` still points to upstream (IceWhaleTech) migration tool downloads for pre-0.3.6 installs (unchanged).
