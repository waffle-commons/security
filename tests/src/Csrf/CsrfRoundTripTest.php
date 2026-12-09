<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Security\Csrf;

use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Waffle\Commons\Contracts\Auth\Constant as AuthConstant;
use Waffle\Commons\Contracts\Constant\Constant;
use Waffle\Commons\Contracts\Security\Csrf\Constant as CsrfConstant;
use Waffle\Commons\Security\Csrf\CsrfBindingResolver;
use Waffle\Commons\Security\Csrf\CsrfTokenManager;
use Waffle\Commons\Security\Csrf\Exception\InvalidCsrfTokenException;
use Waffle\Commons\Security\Middleware\CsrfMiddleware;
use WaffleTests\Commons\Security\Helper\Controller\CsrfController;
use WaffleTests\Commons\Security\Helper\Identity\FakeIdentity;

/**
 * End to end: a token issued with the binding CsrfBindingResolver derives passes CsrfMiddleware, and stops passing
 * once the request's binding changes (D-143).
 */
#[CoversClass(CsrfMiddleware::class)]
#[CoversClass(CsrfBindingResolver::class)]
#[CoversClass(CsrfTokenManager::class)]
final class CsrfRoundTripTest extends TestCase
{
    private const string SID = 'sid-round-trip-0123456789abcdef0123456789abcdef';

    public function testATokenIssuedWithTheDerivedBindingPassesTheMiddleware(): void
    {
        $manager = new CsrfTokenManager(random_bytes(32));
        $request = $this->protectedPost();
        $binding = CsrfBindingResolver::resolve($request) ?? '';
        static::assertSame('anon:' . self::SID, $binding);

        $token = $manager->issue('form:test', $binding);
        $handler = new class implements RequestHandlerInterface {
            public int $calls = 0;

            #[\Override]
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->calls++;

                return new Response(204);
            }
        };

        $response = new CsrfMiddleware($manager)->process(
            $request->withHeader(CsrfConstant::HEADER_NAME, $token->getValue()),
            $handler,
        );

        static::assertSame(204, $response->getStatusCode());
        static::assertSame(1, $handler->calls);
    }

    public function testAnAnonymousTokenStopsPassingOnceTheSessionAuthenticates(): void
    {
        $manager = new CsrfTokenManager(random_bytes(32));
        $anonymous = $this->protectedPost();
        $token = $manager->issue('form:test', CsrfBindingResolver::resolve($anonymous) ?? '');

        $this->expectException(InvalidCsrfTokenException::class);

        new CsrfMiddleware($manager)->process(
            $anonymous->withAttribute(
                AuthConstant::REQUEST_ATTRIBUTE,
                new FakeIdentity(subject: 'user-42'),
            )->withHeader(CsrfConstant::HEADER_NAME, $token->getValue()),
            $this->neverCalledHandler(),
        );
    }

    public function testATokenIssuedWithTheBareSessionIdIsRefused(): void
    {
        // The binding is `anon:<session id>`, never the session id alone.
        $manager = new CsrfTokenManager(random_bytes(32));
        $token = $manager->issue('form:test', self::SID);

        $this->expectException(InvalidCsrfTokenException::class);

        new CsrfMiddleware($manager)->process(
            $this->protectedPost()->withHeader(CsrfConstant::HEADER_NAME, $token->getValue()),
            $this->neverCalledHandler(),
        );
    }

    private function protectedPost(): ServerRequestInterface
    {
        return new ServerRequest('POST', 'https://app.example/protected')
            ->withAttribute(Constant::ATTR_CLASSNAME, CsrfController::class)
            ->withAttribute(Constant::ATTR_METHOD, 'protected')
            ->withAttribute(CsrfConstant::SESSION_REQUEST_ATTRIBUTE, self::SID);
    }

    private function neverCalledHandler(): RequestHandlerInterface
    {
        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(static::never())->method('handle');

        return $handler;
    }
}
