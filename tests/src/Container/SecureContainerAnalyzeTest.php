<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Security\Container;

use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface as PsrContainerInterface;
use Waffle\Commons\Contracts\Auth\SecurityContextInterface;
use Waffle\Commons\Contracts\Container\Exception\ContainerExceptionInterface;
use Waffle\Commons\Contracts\Security\Exception\SecurityExceptionInterface;
use Waffle\Commons\Contracts\Security\SecurityInterface;
use Waffle\Commons\Security\Container\SecureContainer;
use Waffle\Commons\Security\Exception\RefusedServiceException;
use Waffle\Commons\Security\Exception\SecurityException;
use WaffleTests\Commons\Security\Helper\AutowiringContainer;
use WaffleTests\Commons\Security\Helper\Controller\AllowingController;
use WaffleTests\Commons\Security\Helper\Controller\DenyingController;
use WaffleTests\Commons\Security\Helper\Controller\MissingVoterClassController;
use WaffleTests\Commons\Security\Helper\Controller\PublicAccessMethodController;
use WaffleTests\Commons\Security\Helper\Controller\UnvotedController;
use WaffleTests\Commons\Security\Helper\Voter\NotAVoter;

#[CoversClass(SecureContainer::class)]
#[AllowMockObjectsWithoutExpectations]
final class SecureContainerAnalyzeTest extends TestCase
{
    private function makeContainer(): SecureContainer
    {
        return new SecureContainer(
            inner: new AutowiringContainer(),
            security: $this->createStub(SecurityInterface::class),
            securityContext: $this->createStub(SecurityContextInterface::class),
        );
    }

    public function testAnalyzeWithNoVotersAndNoPublicAccessFailsClosed(): void
    {
        // SEC-02: missing policy is treated as deny, not allow.
        $this->expectException(SecurityException::class);
        $this->expectExceptionCode(403);
        $this->expectExceptionMessage('not marked #[PublicAccess]');

        $this->makeContainer()->analyze(UnvotedController::class, 'action');
    }

    // SEC-05 note: the former stray-class-level `#[PublicAccess]` regression
    // fixture is gone — with `Attribute::TARGET_METHOD` in fresh contracts,
    // Mago rejects the placement statically (invalid-attribute-target), so the
    // scenario can no longer exist in a gated codebase. Runtime fail-closed
    // behaviour for unmarked methods stays covered by the tests above/below.

    public function testAnalyzeWithMethodLevelPublicAccessPermitsAction(): void
    {
        // A method-level `#[PublicAccess]` is enough on its own.
        $this->makeContainer()->analyze(PublicAccessMethodController::class, 'publicAction');

        $this->expectNotToPerformAssertions();
    }

    public function testAnalyzeWithSiblingPublicAccessStillFailsClosedForUnmarkedMethod(): void
    {
        // Method-level `#[PublicAccess]` on one action does NOT exempt its sibling.
        $this->expectException(SecurityException::class);
        $this->expectExceptionCode(403);

        $this->makeContainer()->analyze(PublicAccessMethodController::class, 'defaultAction');
    }

    public function testAnalyzeWithAllowingVotersSucceeds(): void
    {
        // Both class- and method-level Voter attributes return true → no exception.
        $this->makeContainer()->analyze(AllowingController::class, 'action');

        $this->expectNotToPerformAssertions();
    }

    public function testAnalyzeWithDenyingVoterThrowsSecurityException(): void
    {
        $this->expectException(SecurityException::class);
        $this->expectExceptionMessage('Security Policy Violation');

        $this->makeContainer()->analyze(DenyingController::class, 'action');
    }

    public function testAnalyzeWithMissingVoterClassThrows(): void
    {
        $this->expectException(SecurityException::class);
        $this->expectExceptionMessage('Voter class');

        $this->makeContainer()->analyze(MissingVoterClassController::class, 'action');
    }

    public function testAnalyzeWithVoterNotImplementingInterfaceThrows(): void
    {
        // The attribute names a voter, but the container resolves that id to an object that is not one: the
        // decision is refused, never skipped. (A #[Voter] naming a non-voter class no longer passes the analyzer:
        // the contract types its name as class-string<VoterInterface>.)
        $inner = $this->createStub(PsrContainerInterface::class);
        $inner->method('get')->willReturn(new NotAVoter());
        $container = new SecureContainer(
            inner: $inner,
            security: $this->createStub(SecurityInterface::class),
            securityContext: $this->createStub(SecurityContextInterface::class),
        );

        $this->expectException(SecurityException::class);
        $this->expectExceptionMessage('must implement VoterInterface');

        $container->analyze(AllowingController::class, 'action');
    }

    public function testVoterResolutionFailureIsWrappedAsSecurityException(): void
    {
        // AUTHZ-01: a voter that cannot be resolved through the container must
        // surface as a 500 SecurityException, never leak the container failure.
        $cause = new class extends \RuntimeException implements \Psr\Container\ContainerExceptionInterface {};
        $inner = $this->createMock(PsrContainerInterface::class);
        $inner->method('get')->willThrowException($cause);

        $container = new SecureContainer(
            inner: $inner,
            security: $this->createStub(SecurityInterface::class),
            securityContext: $this->createStub(SecurityContextInterface::class),
        );

        try {
            $container->analyze(AllowingController::class, 'action');
            static::fail('An unresolvable voter must deny.');
        } catch (SecurityException $e) {
            static::assertSame(500, $e->getCode());
            static::assertStringContainsString('could not be resolved', $e->getMessage());
            // M-security-07: the cause stays chained for the server-side log.
            static::assertSame($cause, $e->getPrevious());
        }
    }

    public function testAnalyzeWithUnreachableTargetThrows(): void
    {
        $this->expectException(SecurityException::class);
        $this->expectExceptionMessage('unreachable');

        // Non-existent class triggers ReflectionException → wrapped as SecurityException.
        $this->makeContainer()->analyze('No\\Such\\Class', 'noSuchMethod');
    }

    public function testResetInvokesResetOnEveryResettableService(): void
    {
        $resettable = new class implements \Waffle\Commons\Contracts\Service\ResettableInterface {
            public int $resetCount = 0;

            #[\Override]
            public function reset(): void
            {
                $this->resetCount++;
            }
        };

        // A plain object that is NOT resettable — must be skipped silently.
        $plain = new \stdClass();

        $container = new SecureContainer(
            inner: $this->createStub(PsrContainerInterface::class),
            security: $this->createStub(SecurityInterface::class),
            securityContext: $this->createStub(SecurityContextInterface::class),
            instances: [$resettable, $plain],
        );

        $container->reset();

        static::assertSame(1, $resettable->resetCount);
    }

    public function testARefusedServiceIsBothAContainerAndASecurityFailure(): void
    {
        // B8: get() may throw only container exceptions, so the refusal carries both markers, and the analysis
        // failure as its previous exception.
        $securityException = new class('denied', 403) extends \RuntimeException implements SecurityExceptionInterface {
            #[\Override]
            public function serialize(): array
            {
                return ['message' => $this->getMessage(), 'code' => $this->getCode()];
            }
        };

        $inner = $this->createMock(PsrContainerInterface::class);
        $inner->method('get')->willReturn(new \stdClass());

        $security = $this->createMock(SecurityInterface::class);
        $security->method('analyze')->willThrowException($securityException);

        $container = new SecureContainer(
            inner: $inner,
            security: $security,
            securityContext: $this->createStub(SecurityContextInterface::class),
        );

        try {
            $container->get('svc');
            static::fail('Expected the refusal.');
        } catch (RefusedServiceException $caught) {
            static::assertInstanceOf(ContainerExceptionInterface::class, $caught);
            static::assertInstanceOf(SecurityExceptionInterface::class, $caught);
            static::assertSame('denied', $caught->getMessage());
            static::assertSame(403, $caught->getCode());
            static::assertSame($securityException, $caught->getPrevious());
        }
    }

    public function testGetWrapsGenericThrowableAsContainerException(): void
    {
        $inner = $this->createMock(PsrContainerInterface::class);
        $inner->method('get')->willThrowException(new \LogicException('unexpected'));

        $container = new SecureContainer(
            inner: $inner,
            security: $this->createStub(SecurityInterface::class),
            securityContext: $this->createStub(SecurityContextInterface::class),
        );

        $this->expectException(\Waffle\Commons\Security\Exception\ContainerException::class);
        $this->expectExceptionMessage('unexpected');

        $container->get('svc');
    }
}
