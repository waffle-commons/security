<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Security\Middleware;

use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Waffle\Commons\Contracts\Auth\SecurityContextInterface;
use Waffle\Commons\Contracts\Auth\UserIdentityInterface;
use Waffle\Commons\Contracts\Http\ClientIpResolverInterface;
use Waffle\Commons\Contracts\RateLimit\RateLimitDecision;
use Waffle\Commons\Contracts\RateLimit\RateLimiterInterface;
use Waffle\Commons\Contracts\Telemetry\Metrics\MetricsRegistryInterface;
use Waffle\Commons\Security\Middleware\RateLimitMiddleware;
use WaffleTests\Commons\Security\Helper\Identity\FakeIdentity;

#[CoversClass(RateLimitMiddleware::class)]
final class RateLimitMiddlewareTest extends TestCase
{
    public function testAnAllowedCallReachesTheAppWithItsQuotaHeaders(): void
    {
        $limiter = $this->createMock(RateLimiterInterface::class);
        $limiter
            ->expects($this->once())
            ->method('consume')
            ->with('ip:203.0.113.7')
            ->willReturn(new RateLimitDecision(true, 100, 99, 1));

        $response = $this->middleware($limiter, null, '203.0.113.7')->process($this->request(), $this->app());

        static::assertSame(204, $response->getStatusCode());
        static::assertSame('100', $response->getHeaderLine('RateLimit-Limit'));
        static::assertSame('99', $response->getHeaderLine('RateLimit-Remaining'));
        static::assertSame('1', $response->getHeaderLine('RateLimit-Reset'));
    }

    public function testAnAuthenticatedCallIsKeyedByItsSubject(): void
    {
        $limiter = $this->createMock(RateLimiterInterface::class);
        $limiter
            ->expects($this->once())
            ->method('consume')
            ->with('sub:alice')
            ->willReturn(new RateLimitDecision(true, 100, 99, 1));

        $this->middleware($limiter, new FakeIdentity('alice'), '203.0.113.7')->process($this->request(), $this->app());
    }

    public function testACallWithoutAnAddressSharesTheAnonymousBucket(): void
    {
        $limiter = $this->createMock(RateLimiterInterface::class);
        $limiter
            ->expects($this->once())
            ->method('consume')
            ->with('anonymous')
            ->willReturn(new RateLimitDecision(true, 100, 99, 1));

        $this->middleware($limiter, null, null)->process($this->request(), $this->app());
    }

    public function testAnEmptyBucketAnswers429WithRetryAfter(): void
    {
        $limiter = $this->createStub(RateLimiterInterface::class);
        $limiter->method('consume')->willReturn(new RateLimitDecision(false, 100, 0, 60, 3));

        $response = $this->middleware($limiter, null, '203.0.113.7')->process($this->request(), $this->app());

        static::assertSame(429, $response->getStatusCode());
        static::assertSame('3', $response->getHeaderLine('Retry-After'));
        static::assertSame('0', $response->getHeaderLine('RateLimit-Remaining'));
        static::assertSame('application/problem+json', $response->getHeaderLine('Content-Type'));
        static::assertStringContainsString('429', (string) $response->getBody());
    }

    public function testAClosedStorageOutageAnswers503WithoutQuotaHeaders(): void
    {
        $limiter = $this->createStub(RateLimiterInterface::class);
        $limiter->method('consume')->willReturn(new RateLimitDecision(false, 100, 0, 0, 1, false));

        $response = $this->middleware($limiter, null, '203.0.113.7')->process($this->request(), $this->app());

        static::assertSame(503, $response->getStatusCode());
        static::assertSame('1', $response->getHeaderLine('Retry-After'));
        static::assertFalse($response->hasHeader('RateLimit-Limit'));
    }

    /** @return iterable<string, array{RateLimitDecision, int, string}> */
    public static function refusals(): iterable
    {
        yield 'an empty bucket' => [new RateLimitDecision(false, 100, 0, 60, 3), 429, 'Too Many Requests'];
        yield 'a closed storage outage' => [
            new RateLimitDecision(false, 100, 0, 0, 1, false),
            503,
            'Service Unavailable',
        ];
    }

    /** The members the error renderer gives any other error: a client parses one shape, whoever refuses it. */
    #[DataProvider('refusals')]
    public function testARefusalIsACompleteProblemDocument(
        RateLimitDecision $decision,
        int $status,
        string $title,
    ): void {
        $limiter = $this->createStub(RateLimiterInterface::class);
        $limiter->method('consume')->willReturn($decision);
        $request = new Psr17Factory()->createServerRequest('GET', 'https://api.example/orders/42?page=2');

        $body = $this->middleware($limiter, null, '203.0.113.7')->process($request, $this->app())->getBody();

        static::assertSame(
            [
                'type' => 'about:blank',
                'title' => $title,
                'status' => $status,
                'detail' => $title,
                'instance' => '/orders/42',
            ],
            json_decode((string) $body, true, flags: JSON_THROW_ON_ERROR),
        );
    }

    public function testAnOpenStorageOutageServesWithoutQuotaHeaders(): void
    {
        $limiter = $this->createStub(RateLimiterInterface::class);
        $limiter->method('consume')->willReturn(new RateLimitDecision(true, 100, 100, 0, 0, false));

        $response = $this->middleware($limiter, null, '203.0.113.7')->process($this->request(), $this->app());

        static::assertSame(204, $response->getStatusCode());
        static::assertFalse($response->hasHeader('RateLimit-Limit'));
    }

    public function testTwoAddressesInOneIpv6Slash64ShareABucket(): void
    {
        $keys = [];
        $limiter = $this->createMock(RateLimiterInterface::class);
        $limiter
            ->expects($this->exactly(2))
            ->method('consume')
            ->willReturnCallback(static function (string $key) use (&$keys): RateLimitDecision {
                $keys[] = $key;

                return new RateLimitDecision(true, 100, 99, 1);
            });

        $this->middleware($limiter, null, '2001:db8:1:2::1')->process($this->request(), $this->app());
        $this->middleware($limiter, null, '2001:db8:1:2:ffff:ffff:ffff:fffe')->process($this->request(), $this->app());

        static::assertSame(['ip:2001:db8:1:2::/64', 'ip:2001:db8:1:2::/64'], $keys);
    }

    public function testTheIpv6PrefixLengthIsConfigurable(): void
    {
        $limiter = $this->createMock(RateLimiterInterface::class);
        $limiter
            ->expects($this->once())
            ->method('consume')
            ->with('ip:2001:db8:1:200::/56')
            ->willReturn(new RateLimitDecision(true, 100, 99, 1));

        $this->middleware($limiter, null, '2001:db8:1:2ab::1', 56)->process($this->request(), $this->app());
    }

    public function testANonByteAlignedIpv6PrefixMasksThePartialByte(): void
    {
        $limiter = $this->createMock(RateLimiterInterface::class);
        $limiter
            ->expects($this->once())
            ->method('consume')
            ->with('ip:2001:db8:1:2a0::/60')
            ->willReturn(new RateLimitDecision(true, 100, 99, 1));

        $this->middleware($limiter, null, '2001:db8:1:2af::1', 60)->process($this->request(), $this->app());
    }

    public function testAnIpv4MappedIpv6AddressIsKeyedByItsIpv4Address(): void
    {
        $limiter = $this->createMock(RateLimiterInterface::class);
        $limiter
            ->expects($this->once())
            ->method('consume')
            ->with('ip:203.0.113.7')
            ->willReturn(new RateLimitDecision(true, 100, 99, 1));

        $this->middleware($limiter, null, '::ffff:203.0.113.7')->process($this->request(), $this->app());
    }

    public function testAnUnparsableAddressIsKeyedVerbatim(): void
    {
        $limiter = $this->createMock(RateLimiterInterface::class);
        $limiter
            ->expects($this->once())
            ->method('consume')
            ->with('ip:not-an-address')
            ->willReturn(new RateLimitDecision(true, 100, 99, 1));

        $this->middleware($limiter, null, 'not-an-address')->process($this->request(), $this->app());
    }

    #[DataProvider('invalidPrefixLengths')]
    public function testAnOutOfRangeIpv6PrefixLengthIsRejected(int $prefixLength): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->middleware($this->createStub(RateLimiterInterface::class), null, null, $prefixLength);
    }

    /** @return iterable<string, array{int}> */
    public static function invalidPrefixLengths(): iterable
    {
        yield 'zero' => [0];
        yield 'above 128' => [129];
    }

    public function testAnEmptyBucketIsLoggedWithTheKeyClassAndTheClientIp(): void
    {
        $limiter = $this->createStub(RateLimiterInterface::class);
        $limiter->method('consume')->willReturn(new RateLimitDecision(false, 100, 0, 60, 3));
        $logger = $this->createMock(LoggerInterface::class);
        $logger
            ->expects($this->once())
            ->method('warning')
            ->with(
                static::stringContains('[rate-limit]'),
                static::callback(
                    static fn(array $context): bool => (
                        $context['key_class'] === 'ip'
                        && $context['ip'] === '203.0.113.7'
                        && $context['peer'] === '10.0.0.2'
                        && $context['mode'] === RateLimitMiddleware::DENIAL_MODE_LIMIT
                        && $context['uri'] === '/api/orders'
                    ),
                ),
            );

        $this->middleware($limiter, null, '203.0.113.7', logger: $logger)->process($this->request(), $this->app());
    }

    public function testAnAuthenticatedDenialLogsTheSubjectClassNeverTheSubject(): void
    {
        $limiter = $this->createStub(RateLimiterInterface::class);
        $limiter->method('consume')->willReturn(new RateLimitDecision(false, 100, 0, 60, 3));
        $logger = $this->createMock(LoggerInterface::class);
        $logger
            ->expects($this->once())
            ->method('warning')
            ->with(
                static::anything(),
                static::callback(
                    static fn(array $context): bool => $context['key_class'] === 'sub'
                    && $context['ip'] === '203.0.113.7'
                    && !in_array('alice', $context, true),
                ),
            );

        $this->middleware($limiter, new FakeIdentity('alice'), '203.0.113.7', logger: $logger)->process(
            $this->request(),
            $this->app(),
        );
    }

    public function testDenialsAreCountedByModeOnly(): void
    {
        $limiter = $this->createStub(RateLimiterInterface::class);
        $limiter->method('consume')->willReturnOnConsecutiveCalls(
            new RateLimitDecision(false, 100, 0, 60, 3),
            new RateLimitDecision(false, 100, 0, 0, 1, false),
        );
        $calls = [];
        $metrics = $this->createMock(MetricsRegistryInterface::class);
        $metrics
            ->expects($this->exactly(2))
            ->method('increment')
            ->willReturnCallback(static function (string $name, float $value, array $labels) use (&$calls): void {
                $calls[] = [$name, $value, $labels];
            });

        $middleware = $this->middleware($limiter, null, null, metrics: $metrics);
        $middleware->process($this->request(), $this->app());
        $middleware->process($this->request(), $this->app());

        static::assertSame(
            [
                [RateLimitMiddleware::DENIALS_METRIC, 1.0, ['mode' => RateLimitMiddleware::DENIAL_MODE_LIMIT]],
                [RateLimitMiddleware::DENIALS_METRIC, 1.0, ['mode' => RateLimitMiddleware::DENIAL_MODE_STORAGE_CLOSED]],
            ],
            $calls,
        );
    }

    public function testAnAllowedCallIsNeitherLoggedNorCounted(): void
    {
        $limiter = $this->createStub(RateLimiterInterface::class);
        $limiter->method('consume')->willReturn(new RateLimitDecision(true, 100, 99, 1));
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->never())->method('warning');
        $metrics = $this->createMock(MetricsRegistryInterface::class);
        $metrics->expects($this->never())->method('increment');

        $this->middleware($limiter, null, '203.0.113.7', logger: $logger, metrics: $metrics)->process(
            $this->request(),
            $this->app(),
        );
    }

    private function middleware(
        RateLimiterInterface $limiter,
        ?UserIdentityInterface $identity,
        ?string $ip,
        int $ipv6PrefixLength = 64,
        ?LoggerInterface $logger = null,
        ?MetricsRegistryInterface $metrics = null,
    ): RateLimitMiddleware {
        $context = $this->createStub(SecurityContextInterface::class);
        $context->method('getIdentity')->willReturn($identity);
        $resolver = $this->createStub(ClientIpResolverInterface::class);
        $resolver->method('resolve')->willReturn($ip);

        return new RateLimitMiddleware(
            $limiter,
            $resolver,
            $context,
            new Psr17Factory(),
            $ipv6PrefixLength,
            $logger ?? new NullLogger(),
            $metrics,
        );
    }

    private function request(): ServerRequestInterface
    {
        return new Psr17Factory()->createServerRequest('GET', '/api/orders', ['REMOTE_ADDR' => '10.0.0.2']);
    }

    private function app(): RequestHandlerInterface
    {
        return new class implements RequestHandlerInterface {
            #[\Override]
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return new Psr17Factory()->createResponse(204);
            }
        };
    }
}
