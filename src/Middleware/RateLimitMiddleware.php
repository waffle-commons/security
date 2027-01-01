<?php

declare(strict_types=1);

namespace Waffle\Commons\Security\Middleware;

use InvalidArgumentException;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Waffle\Commons\Contracts\Auth\SecurityContextInterface;
use Waffle\Commons\Contracts\Http\ClientIpResolverInterface;
use Waffle\Commons\Contracts\RateLimit\RateLimitDecision;
use Waffle\Commons\Contracts\RateLimit\RateLimiterInterface;
use Waffle\Commons\Contracts\Telemetry\Metrics\MetricsRegistryInterface;
use Waffle\Commons\Utils\Http\LoggedRequestTarget;

/**
 * Token-bucket rate limiting at the edge ([NET-01], RFC-017 §3.1). Stateless.
 *
 * The key is the authenticated subject when there is one (mount it after authentication), the client IP
 * resolved behind trusted proxies otherwise. An IPv6 client is keyed by its network prefix (`/64` by default,
 * `$ipv6PrefixLength`), since a single holder controls every address in it; an IPv4 client, and an IPv4-mapped
 * IPv6 address, by its full IPv4 address. An empty bucket answers `429` with `Retry-After`; a storage
 * outage under `on_storage_failure: closed` answers `503`. Both bodies are complete problem documents
 * (RFC 9457), as the error renderer writes them. Enforced decisions carry `RateLimit-Limit`,
 * `RateLimit-Remaining` and `RateLimit-Reset` on every response.
 *
 * Every refusal is logged on the SECURITY channel (the key class, `sub`, `ip` or `anonymous`, the client IP and
 * the TCP peer, the path; never the subject itself) and counted as `waffle_ratelimit_denials_total{mode}`, labelled by
 * mode only: a key would be unbounded cardinality.
 */
final readonly class RateLimitMiddleware implements MiddlewareInterface
{
    public const int DEFAULT_IPV6_PREFIX_LENGTH = 64;

    public const string DENIALS_METRIC = 'waffle_ratelimit_denials_total';

    /** The bucket was empty: a `429`. */
    public const string DENIAL_MODE_LIMIT = 'limit';

    /** The storage was down under `on_storage_failure: closed`: a `503`. */
    public const string DENIAL_MODE_STORAGE_CLOSED = 'storage_closed';

    /** The first 12 bytes of an IPv4-mapped IPv6 address (`::ffff:0:0/96`, RFC 4291 §2.5.5.2). */
    private const string IPV4_MAPPED_PREFIX = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff";

    public function __construct(
        private RateLimiterInterface $limiter,
        private ClientIpResolverInterface $clientIp,
        private SecurityContextInterface $securityContext,
        private ResponseFactoryInterface $responseFactory,
        private int $ipv6PrefixLength = self::DEFAULT_IPV6_PREFIX_LENGTH,
        private LoggerInterface $logger = new NullLogger(),
        private ?MetricsRegistryInterface $metrics = null,
    ) {
        if ($ipv6PrefixLength < 1 || $ipv6PrefixLength > 128) {
            throw new InvalidArgumentException('The IPv6 rate-limit prefix length must be between 1 and 128.');
        }
    }

    /** @throws \InvalidArgumentException From the PSR-17 factory on an invalid status code. */
    #[\Override]
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $identity = $this->securityContext->getIdentity();
        $ip = $this->clientIp->resolve($request);
        if ($identity !== null) {
            [$keyClass, $key] = ['sub', 'sub:' . $identity->subject];
        } elseif ($ip !== null) {
            [$keyClass, $key] = ['ip', 'ip:' . $this->clientNetwork($ip)];
        } else {
            [$keyClass, $key] = ['anonymous', 'anonymous'];
        }

        $decision = $this->limiter->consume($key);

        if ($decision->allowed) {
            return self::withQuota($handler->handle($request), $decision);
        }

        $this->recordDenial($request, $decision, $keyClass, $ip);

        $status = $decision->enforced ? 429 : 503;
        $response = $this->responseFactory
            ->createResponse($status)
            ->withHeader('Content-Type', 'application/problem+json')
            ->withHeader('Retry-After', (string) $decision->retryAfterSeconds);
        $response->getBody()->write(self::problem($status, $request->getUri()->getPath()));
        $response->getBody()->rewind();

        return self::withQuota($response, $decision);
    }

    /** The body of a refusal, member for member what the error renderer gives: the detail adds nothing to the title. */
    private static function problem(int $status, string $path): string
    {
        $title = $status === 429 ? 'Too Many Requests' : 'Service Unavailable';

        return json_encode(
            [
                'type' => 'about:blank',
                'title' => $title,
                'status' => $status,
                'detail' => $title,
                'instance' => $path,
            ],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE,
        );
    }

    private function recordDenial(
        ServerRequestInterface $request,
        RateLimitDecision $decision,
        string $keyClass,
        ?string $ip,
    ): void {
        $mode = $decision->enforced ? self::DENIAL_MODE_LIMIT : self::DENIAL_MODE_STORAGE_CLOSED;
        $this->metrics?->increment(self::DENIALS_METRIC, 1.0, ['mode' => $mode]);
        $this->logger->warning('[rate-limit] Call refused ({mode}) for a {key_class} key.', [
            'mode' => $mode,
            'key_class' => $keyClass,
            'ip' => $ip ?? 'unknown',
            'peer' => $request->getServerParams()['REMOTE_ADDR'] ?? 'unknown',
            // The path and the query's names only: a query value may be a token.
            'uri' => LoggedRequestTarget::of($request->getUri()->getPath(), $request->getUri()->getQuery()),
        ]);
    }

    /**
     * The bucket an address falls in: an IPv4 address as is, an IPv6 address as its `/prefix` network.
     */
    private function clientNetwork(string $ip): string
    {
        $packed = inet_pton($ip);
        if ($packed === false || strlen($packed) !== 16) {
            return $ip;
        }

        if (str_starts_with($packed, self::IPV4_MAPPED_PREFIX)) {
            return self::unpack(substr($packed, 12), $ip);
        }

        $fullBytes = intdiv($this->ipv6PrefixLength, 8);
        $remainingBits = $this->ipv6PrefixLength % 8;
        $masked = substr($packed, 0, $fullBytes);
        if ($remainingBits > 0) {
            $masked .= chr(ord($packed[$fullBytes]) & ((0xFF << (8 - $remainingBits)) & 0xFF));
        }

        return self::unpack(str_pad($masked, 16, "\x00"), $ip) . '/' . $this->ipv6PrefixLength;
    }

    /** `inet_ntop()` cannot fail on the 4 or 16 bytes passed here; the fallback only satisfies its return type. */
    private static function unpack(string $packed, string $fallback): string
    {
        $address = inet_ntop($packed);

        return $address === false ? $fallback : $address;
    }

    private static function withQuota(ResponseInterface $response, RateLimitDecision $decision): ResponseInterface
    {
        if (!$decision->enforced) {
            return $response;
        }

        return $response
            ->withHeader('RateLimit-Limit', (string) $decision->limit)
            ->withHeader('RateLimit-Remaining', (string) $decision->remaining)
            ->withHeader('RateLimit-Reset', (string) $decision->resetSeconds);
    }
}
