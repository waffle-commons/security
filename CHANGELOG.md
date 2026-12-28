# Changelog — waffle-commons/security

All notable changes to this component are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Released in lockstep with the Waffle Commons umbrella tag.

## [Unreleased]

### Added
- `Exception\RefusedServiceException`: `SecureContainer::get()` refuses a service its security analysis rejects with it. It is both a container exception and a `SecurityExceptionInterface`, with the analysis failure as its previous exception (B8).
- `SecurityMiddleware` and `CsrfMiddleware` take an optional `ClientIpResolverInterface`, their last parameter: a denial is logged with the client behind the trusted proxies (`ip`) and the TCP peer (`peer`), which `RateLimitMiddleware` logs too.

### Deprecated
- `SecureContainer::classDefinitions()`, read by the AOT compiler only: the compiled container is retired (2026-12-28). Removed in 1.0.0-RC1.
- `CsrfTokenManager::refresh()` (use `issue()`), `revoke()` (rotate the signing secret) and `hasValid()` (call `issue()`), with the native `#[\Deprecated]` attribute (D-144 to D-146).
- `SecurityException::serialize()` and `CsrfException::serialize()`, with the native attribute: read `getMessage()` and `getCode()` (D-148).
- All removed in 1.0.0-RC1.

### Security
- S-A01-01.
- S-B1-02 (MEDIUM, queue).
- S-B1-07 (LOW, queue).
- S-B1-08 (LOW, queue).
- S-A06-02 (MEDIUM, security). `RateLimitMiddleware` takes an optional `ipv6PrefixLength` (default `64`).
- S-A04-08 (LOW, security). Tokens issued before this release no longer validate: re-issue them, as after a key rotation.
- S-A09-03 (LOW, security). `RateLimitMiddleware` takes an optional SECURITY-channel `logger` and `metrics` registry (`waffle_ratelimit_denials_total{mode}`).
- S-W1-02 (MEDIUM, security).
- S-A03-04 (LOW, security).
- Second audit, S-A04-02 (LOW, utils): the fix is in `waffle-commons/utils`; the CSRF suite covers it.
- Second audit, S-A09-02 (LOW, auth).
- Second audit, S-A03-01 (MEDIUM, skeleton).

### Fixed
- `SecurityMiddleware::$logger` is `readonly`, and reads as `LoggerInterface` (a `NullLogger` when none
  is given); `AbstractSecurity::$level` carries `#[WorkerSafe]`. The constructor sets both, once, and a
  container's dev-mode compliance scan (DIAG-02, live on every boot since D-076) refused either one
  registered as a shared instance.
- M-security-07: `SecureContainer` keeps the inner failure as the previous exception when it rewraps one, in `get()` and on voter resolution.
- M-security-03: `SecurityMiddleware::process()` carries `#[\Override]`, like the other middlewares.

### Changed
- The body of a `RateLimitMiddleware` refusal (429, or 503 on a storage outage in `closed` mode) is a complete problem document, with the `type`, `title`, `status`, `detail` and `instance` the error handler writes; it held only `title` and `status`.
- **The 0.1.0-beta8 security contracts (FRZ-01).**
  - `SecureContainer` implements `LockableContainerInterface` and `CompilableContainerInterface` by forwarding `lock()` and `classDefinitions()` to its inner container, and throws a `ContainerException` when that container cannot (D-076, D-077).
  - `set()` takes `object|string` and registers only through an inner Waffle container (D-075).
  - `get()` refuses an entry that is not an object with a `ContainerException`.
  - `analyze()` takes the decision subject as `?object` (D-151, D-152): a non-object subject is a `TypeError`.
  - `Exception\ContainerException` and `Exception\NotFoundException` implement the contracts' container markers, not PSR-11's alone (D-078).
- **CSRF (D-142, D-143, B9).**
  - `CsrfTokenManager` binds a token to `(id, binding)`, the parameter `$sessionId` is now `$binding`, and an empty one is refused as `CSRF binding must not be empty.`.
  - A negative TTL is refused with an `InvalidArgumentException`, in `issue()` and as the constructor's default. It used to issue a token that never expired.
  - `CsrfToken::isExpired()` requires the caller's time: the token no longer reads the system clock.
- **Breaking:** requires PHP `^8.5.14` (was `^8.5`), the security release of December 2026.
- CI: TruffleHog v3.100.1 (pinned with its `version:` input), igor-php 0.11.0 (pinned for every step of the igor job), Composer 2.11.2 and the Codecov CLI v11.3.2, each a fixed release.
- Development dependencies: PHPUnit 12.5.45, psalm 6.21.4, igor-php `^0.11.0` and mago `^1.61`. `phpunit.xml` drops `cacheResult`, the PHPUnit 12.5 default.
- `composer igor` runs `scripts/igor-pinned.sh`: igor-php 0.11.0, the release pinned there, kept in `vendor/` after its first download.
- `composer mago` runs `scripts/mago-pinned.sh`: Mago 1.61.0, the release pinned there, checked against its SHA-256 before it runs, kept in `vendor/` after its first download.
- `igor.json`: `Psr\` is back among the safe namespaces, which igor's own defaults include.
- `CsrfTokenManager`: secrets must carry 32 bytes of key material; hex and base64 are decoded first (the rule of utils' `Security\KeyMaterial`: at least 10 distinct bytes, no repeated 8-byte sequence, no `changeme`). A weaker secret throws `InvalidArgumentException`, whose message states the rule.
- M-security-05: `CsrfTokenManager` and `AnonymousSessionMiddleware` use utils' `Codec\Base64Url` instead of their own base64url copies.
- M-http-20: `CorsMiddleware` uses utils' `Http\DefaultPort` to recognise a default port in its own origin.

## [0.1.0-beta7] — 2026-11

**Theme: rate limiting (NET-01).**

### Added
- **Rate limiting (NET-01, RFC-017 §3.1).** `RateLimit\RateLimiter` implements `RateLimiterInterface` over the shared `LimiterStateStorageInterface` (token bucket) with a `StorageFailureMode` (`on_storage_failure`: `open` by default, logged and unenforced; `closed` answers 503). `Middleware\RateLimitMiddleware` keys calls by authenticated subject, else by the client IP resolved behind trusted proxies, answers `429` with `Retry-After` on an empty bucket and sets `RateLimit-Limit` / `-Remaining` / `-Reset` on enforced responses.
- A storage outage is counted, as NET-01 specifies: `RateLimiter` takes an optional `MetricsRegistryInterface` and
  increments `waffle_ratelimit_storage_errors_total{mode}` (`RateLimiter::STORAGE_ERRORS_METRIC`, labelled by
  failure mode only) next to its warning, whose message now names the mode.

### Dependencies
- `nyholm/psr7` is a development dependency for the component's own tests.

## [0.1.0-beta6] — 2026-09

**Theme: lazy, voter-gated subject resolution.**

### Added
- `SecureContainer` accepts an optional `SubjectResolverInterface`. The subject is resolved **only after** voter discovery finds at least one `#[Voter]`, so `#[PublicAccess]` actions with no voters never invoke it — no false 403 and no hydration cost on public routes. A resolver failure is fail-closed: 403, logged on the SECURITY channel, never a silent null fallback (SEC-05).

### Changed
- `SecurityMiddleware` writes the normalised `_classname`/`_method` attributes back onto the request after unpacking the array shape, so every downstream consumer sees one canonical form.

### Fixed
- CSRF validation failures are logged on the dedicated SECURITY channel with IP and a missing-vs-invalid reason, instead of surfacing as an undifferentiated CRITICAL entry (Beta6 audit FIX-01).

### Documentation
- The README now links into the central Diátaxis documentation tree (DOC-02).

## [0.1.0-beta5] — 2026-07-08

**Theme: context-aware ABAC & voter tracing.**

### Added
- **Context-aware authorization (AUTHZ-01).** `SecureContainer::analyze()` now threads a request-scoped `SecurityContextInterface` (the authenticated identity) plus the current PSR-7 `ServerRequestInterface` into `VoterInterface::decide($context, $subject)`. Voters can finally see *who* is acting and *what* they are acting on, making ownership / IDOR rules expressible (e.g. an `OwnerVoter` that grants only when the authenticated subject matches the resource owner). Deny-by-default (no `#[Voter]` → 403 unless `#[PublicAccess]`) and the fail-closed analyze snapshot are unchanged.
- Telemetry spans on every voter consensus run: `analyze()` opens a `waffle.security.authorize` internal span (carrying `code.namespace` / `code.function`), records the exception and marks the span `Error` on denial, and always ends it — defaulting to the contracts `NullTracer` so the SDK never enters core (OBS-01).

### Changed
- **Voters are now resolved THROUGH the container (AUTHZ-01).** A `#[Voter]` class-string is fetched via the inner PSR-11 container (`$inner->get($voterName)`) instead of a context-free `new $voterName()`, so voters are autowired with their declared collaborators; an unresolvable voter fails closed as a 500 configuration error.
- `SecurityMiddleware` forwards the active request into `analyze()` so the decision subject reaches the voters.
- Enabled the Mago `cyclomatic-complexity` lint with a threshold of `50`.

## [0.1.0-beta4] — 2026-06-13

**Theme: core security hardening (RC-readiness).**

### Added
- Session-fixation mitigation: `WAFFLE_SID` rotation on privilege change with `HttpOnly`/`Secure`/`SameSite` cookie defaults, plus cryptographic CSRF token binding to the authenticated subject / anon-sid (SEC-01).
- Fail-closed CORS: `Cors\CorsPolicy` + `Middleware\CorsMiddleware` — rejects un-allowlisted origins, bans wildcard origins on credentialed endpoints (SEC-04).

### Changed
- Timing-safe comparisons (`hash_equals()`) audited and enforced across token / CSRF surfaces (SEC-03).
- Worker-safety migration to igor-php 0.7 (`#[WorkerSafe]`).

## [0.1.0-beta3] — 2026-06-07

**Theme: identity federation & stateless persistence (ecosystem wave).**

### Added
- `SecureContainer` forwards `reset()` to the decorated container, so request-scoped services behind the security decorator join the kernel reset chain between FrankenPHP worker requests.

### Changed
- **Authentication decoupled into `waffle-commons/auth` (RFC-021).** All authentication concerns — JWT validation, OAuth2/OIDC, API keys, HTTP Basic and the `X-Wfl-Assert-User` gateway assertions — now live in the new Universal Authentication Bridge component. `security` keeps attribute-based access control (ABAC voters, `#[PublicAccess]`), the stateless HMAC CSRF manager and the secure container. **Upgrade path:** require `waffle-commons/auth`, wire `AuthenticationMiddleware` between `AnonymousSessionMiddleware` and routing, and read the verified identity from the `_auth_identity` request attribute — see `auth/CHANGELOG.md` and `documentation/how-to/authentication.md`.
- Lockstep version bump; `composer.lock` refreshed with the beta-3 dependency wave.

## [0.1.0-beta2.1] — 2026-05-30

### Changed
- Lockstep re-tag of `0.1.0-beta2` (umbrella housekeeping patch) — no source changes in this component.

## [0.1.0-beta2] — 2026-05-29

### Changed
- Lockstep version bump only. No behavioural changes since `0.1.0-beta1`.
- `composer.lock` refreshed to align with the ecosystem-wide dependency wave.

## [0.1.0-beta1]

See the umbrella [CHANGELOG](../CHANGELOG.md#010-beta1) for the full Beta-1 narrative — fail-closed ABAC default (deny without `#[Voter]` unless `#[PublicAccess]`), stateless HMAC CSRF bound to a per-browser session id via `AnonymousSessionMiddleware`, `WAFFLE_SID` cookie publication, `SecureContainer` decorator.
