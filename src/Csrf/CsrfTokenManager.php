<?php

declare(strict_types=1);

namespace Waffle\Commons\Security\Csrf;

use DateInterval;
use DateTimeImmutable;
use InvalidArgumentException;
use SensitiveParameter;
use Waffle\Commons\Contracts\Security\Csrf\Constant as CsrfConstant;
use Waffle\Commons\Contracts\Security\Csrf\CsrfTokenInterface;
use Waffle\Commons\Contracts\Security\Csrf\CsrfTokenManagerInterface;
use Waffle\Commons\Utils\Codec\Base64Url;
use Waffle\Commons\Utils\Security\KeyMaterial;

/**
 * Stateless **signed double-submit** CSRF token manager with anonymous-session
 * binding (Beta-1 / SEC-01 option C).
 *
 * Replaces the cache-backed implementation. The token is a self-validating
 * payload — no cache lookup, no global cache key, no cross-user contamination.
 *
 * Wire format (binary, then base64url-encoded):
 *
 *     nonce (16 bytes) || expiresAt (8 bytes BE uint64) || hmac (32 bytes)
 *
 * `hmac = HMAC-SHA256(nonce || expiresAt || len(id) || id || binding, secret)`,
 * where `len(id)` is the id's byte length as a 4-byte big-endian uint32, so the
 * boundary between the id and the binding is unambiguous.
 *
 * Both the logical `id` AND the binding are folded into the HMAC payload. The
 * binding is the one {@see CsrfBindingResolver} derives from the request:
 * `auth:<subject>` for an authenticated identity, else `anon:<session id>`, the
 * per-browser session id (the `WAFFLE_SID` cookie, published on the request by
 * {@see \Waffle\Commons\Security\Middleware\AnonymousSessionMiddleware}). A
 * token minted for one (id, binding) pair cannot validate against any other.
 *
 * Validation:
 *   1. base64url-decode and length-check (`56 bytes` exactly);
 *   2. reject if the embedded `expiresAt` is in the past (zero ⇒ no expiry);
 *   3. recompute HMAC over `(nonce || expiresAt || len(id) || id || binding)`;
 *   4. `hash_equals()` against the supplied HMAC.
 *
 * **Fail-closed boot:** the secret must carry at least `MIN_SECRET_BYTES` (32)
 * bytes of key material under {@see KeyMaterial} (a hex or base64 secret is
 * decoded first); a weaker one throws `InvalidArgumentException`. The rule
 * applies to the secret this manager receives, a caller-derived one (HKDF)
 * included.
 *
 * **Stateless guarantee:** no instance state lives between requests; no I/O.
 */
final readonly class CsrfTokenManager implements CsrfTokenManagerInterface
{
    private const string HMAC_ALGO = 'sha256';
    private const int NONCE_BYTES = 16;
    private const int TIMESTAMP_BYTES = 8;
    private const int HMAC_BYTES = 32;
    private const int PAYLOAD_BYTES = self::NONCE_BYTES + self::TIMESTAMP_BYTES + self::HMAC_BYTES;

    public function __construct(
        #[SensitiveParameter]
        private string $secret,
        private int $defaultTtl = CsrfConstant::DEFAULT_TTL,
    ) {
        if (!KeyMaterial::isStrong($this->secret, CsrfConstant::MIN_SECRET_BYTES)) {
            throw new InvalidArgumentException(sprintf(
                'CSRF signing secret must carry at least %s; refusing to initialize the token manager.',
                KeyMaterial::rule(CsrfConstant::MIN_SECRET_BYTES),
            ));
        }

        // B9: a negative TTL would issue tokens that never expire; fail closed at boot instead.
        if ($this->defaultTtl < 0) {
            throw new InvalidArgumentException(sprintf(
                'The default CSRF token TTL is 0 (no expiry) or a positive number of seconds, %d given.',
                $this->defaultTtl,
            ));
        }
    }

    #[\Override]
    public function issue(string $id, string $binding, ?int $ttlSeconds = null): CsrfTokenInterface
    {
        if ($binding === '') {
            throw new InvalidArgumentException('CSRF binding must not be empty.');
        }

        // B9: a negative TTL is a caller error, refused rather than issued as a token that never expires.
        if ($ttlSeconds !== null && $ttlSeconds < 0) {
            throw new InvalidArgumentException(sprintf(
                'A CSRF token TTL is 0 (no expiry) or a positive number of seconds, %d given.',
                $ttlSeconds,
            ));
        }

        $ttl = $ttlSeconds ?? $this->defaultTtl;
        $now = new DateTimeImmutable();
        $expiresAt = $ttl > 0 ? $now->add(new DateInterval('PT' . $ttl . 'S')) : null;
        $expiresAtTimestamp = $expiresAt?->getTimestamp() ?? 0;

        $nonce = random_bytes(self::NONCE_BYTES);
        $timestampBytes = pack('J', $expiresAtTimestamp);
        $hmac = $this->mac($nonce, $timestampBytes, $id, $binding);

        $value = Base64Url::encode($nonce . $timestampBytes . $hmac);

        return new CsrfToken(id: $id, value: $value, issuedAt: $now, expiresAt: $expiresAt);
    }

    #[\Override]
    public function validate(string $id, string $binding, string $candidate): bool
    {
        if ($binding === '') {
            return false;
        }

        $raw = Base64Url::decode($candidate);
        if ($raw === null || strlen($raw) !== self::PAYLOAD_BYTES) {
            return false;
        }

        $nonce = substr($raw, 0, self::NONCE_BYTES);
        $timestampBytes = substr($raw, self::NONCE_BYTES, self::TIMESTAMP_BYTES);
        $providedHmac = substr($raw, self::NONCE_BYTES + self::TIMESTAMP_BYTES);

        /** @var array{1: int} $unpacked */
        $unpacked = unpack('J', $timestampBytes);
        $expiresAtTimestamp = $unpacked[1];

        if ($expiresAtTimestamp !== 0 && $expiresAtTimestamp <= time()) {
            return false;
        }

        $expectedHmac = $this->mac($nonce, $timestampBytes, $id, $binding);

        return hash_equals($expectedHmac, $providedHmac);
    }

    /**
     * @deprecated since 0.1.0-beta8: it is issue() with the default TTL; use issue(); removed in 1.0.0-RC1
     */
    #[\Override]
    #[\Deprecated(message: 'use issue()', since: '0.1.0-beta8')]
    public function refresh(string $id, string $binding): CsrfTokenInterface
    {
        return $this->issue($id, $binding);
    }

    /**
     * @deprecated since 0.1.0-beta8: a stateless token cannot be revoked one by one; use a rotation of the
     *             signing secret, which invalidates every token; removed in 1.0.0-RC1
     */
    #[\Override]
    #[\Deprecated(message: 'rotate the signing secret to invalidate every token', since: '0.1.0-beta8')]
    public function revoke(string $id): void
    {
        // Stateless: individual tokens cannot be revoked without rotating the
        // signing secret. Documented in the interface contract.
    }

    /**
     * @deprecated since 0.1.0-beta8: a stateless implementation keeps no inventory of its tokens; use issue();
     *             removed in 1.0.0-RC1
     */
    #[\Override]
    #[\Deprecated(message: 'call issue()', since: '0.1.0-beta8')]
    public function hasValid(string $id): bool
    {
        // No server-side inventory. Callers MUST issue() rather than rely on this.
        return false;
    }

    private function mac(string $nonce, string $timestampBytes, string $id, string $binding): string
    {
        return hash_hmac(
            self::HMAC_ALGO,
            $nonce . $timestampBytes . pack('N', strlen($id)) . $id . $binding,
            $this->secret,
            binary: true,
        );
    }
}
