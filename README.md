# MyCasa-UserService

This is the MyCasa fork of IceWhale's [CasaOS-UserService](https://github.com/IceWhaleTech/CasaOS-UserService). [MyCasa](https://github.com/craigmoyle/MyCasa) is a maintained fork of CasaOS, which is end-of-life upstream. It is not affiliated with or endorsed by IceWhale.

User service handles users, login and tokens for CasaOS: registration of the first admin, password login, token refresh, avatars and user settings.

## Version

v0.4.19, based on upstream tag `v0.4.8`. Release: [v0.4.19](https://github.com/craigmoyle/MyCasa-UserService/releases/tag/v0.4.19); asset `linux-amd64-casaos-user-service-v0.4.19.tar.gz` (with a `.sha256` file next to it). Earlier: v0.4.18 (dependency uplift).

## What MyCasa changed

- **Request log (v0.4.19).** The request log no longer records the URL query, so a login token passed as `?token=` is not written to the journal.
- Dependencies raised, Go 1.26.12. govulncheck went from 22 reachable, 24 package-level and 27 module-level findings to none. gorm and the sqlite driver are unchanged, so the database format is untouched.
- Echo 4.10 to 4.16.6 with `echo-jwt`. The v2 router skips JWT for loopback callers, so it now sets `e.IPExtractor` (trusting only loopback). Regression tests: `route/v2_test.go`.
- One visible difference: a tokenless v2 request gets 401 with the echo-jwt message instead of "Unauthorized". The status code is the same.
- The message bus client is generated from the pinned MessageBus v0.4.4-3-alpha2 spec.
- Reproducible build, release workflow, Dependabot, actions on Node 24.

Reported but not fixed (login rate limiter is global, unsalted MD5 passwords, a panic in the message bus event listener when the bus restarts, and more): [release/NOTES.md](release/NOTES.md).

## Build

`release/build.sh` builds `dist/linux-amd64-casaos-user-service-<version>.tar.gz` and its `.sha256`. It needs Go 1.26.12 and network access (`go generate`, modules). Reproducible run in Docker:

```bash
docker run --rm --platform linux/amd64 -v "$PWD":/src -w /src golang:1 release/build.sh
```

The header of the script lists the options.

## Release

Push a tag `v*` that matches `release/VERSION`. The workflow `.github/workflows/release-craig.yml` builds the tarball and uploads it, with its `.sha256`, to the GitHub release for that tag. Upstream's workflows are disabled (`*.disabled`).

## Install and update

This component is installed as part of the MyCasa release set, not on its own. On an existing CasaOS install:

```bash
curl -fsSLo update.sh https://raw.githubusercontent.com/craigmoyle/MyCasa/main/update.sh
sudo bash update.sh --check
sudo bash update.sh
```

See the [MyCasa README](https://github.com/craigmoyle/MyCasa#readme) for scope, what is tested, rollback, and the other components.
Binaries, services, config paths (`/etc/casaos`, `/var/lib/casaos`), Go module paths and release asset names keep the CasaOS names on purpose, so existing installs and updates keep working.

## Credits and licence

CasaOS was created by IceWhale Technology and its contributors. MyCasa keeps upstream's history and licence: Apache License 2.0, in [LICENSE](LICENSE). Not endorsed by IceWhale. Upstream: <https://github.com/IceWhaleTech/CasaOS-UserService>.
