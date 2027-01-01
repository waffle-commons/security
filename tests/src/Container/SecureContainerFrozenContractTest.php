<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Security\Container;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\IgnoreDeprecations;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface as PsrContainerInterface;
use Waffle\Commons\Contracts\Auth\SecurityContextInterface;
use Waffle\Commons\Contracts\Container\CompilableContainerInterface;
use Waffle\Commons\Contracts\Container\ContainerInterface;
use Waffle\Commons\Contracts\Container\Exception\ContainerExceptionInterface;
use Waffle\Commons\Contracts\Container\Exception\NotFoundExceptionInterface;
use Waffle\Commons\Contracts\Container\LockableContainerInterface;
use Waffle\Commons\Contracts\Security\SecurityInterface;
use Waffle\Commons\Security\Container\SecureContainer;
use Waffle\Commons\Security\Exception\ContainerException;
use Waffle\Commons\Security\Exception\NotFoundException;
use Waffle\Commons\Security\Exception\RefusedServiceException;

/**
 * The secure container under the 0.1.0-beta8 container contracts: it forwards locking and compilation to its inner
 * container (D-076, D-077), hands out objects only, and throws the contracts' container markers (D-078).
 */
#[CoversClass(SecureContainer::class)]
#[CoversClass(RefusedServiceException::class)]
final class SecureContainerFrozenContractTest extends TestCase
{
    public function testLockClosesTheInnerContainer(): void
    {
        $inner = $this->createMock(LockableContainerInterface::class);
        $inner->expects($this->once())->method('lock');

        $this->secure($inner)->lock();
    }

    public function testLockRefusesAnInnerContainerThatCannotLock(): void
    {
        $this->expectException(ContainerException::class);
        $this->expectExceptionMessage('cannot lock its registrations');

        $this->secure($this->createStub(PsrContainerInterface::class))->lock();
    }

    /** @deprecated since 0.1.0-beta8: tests a deprecated method; removed with it in 1.0.0-RC1 */
    public function testClassDefinitionsAreTheInnerContainers(): void
    {
        $inner = $this->createStub(CompilableContainerInterface::class);
        $inner->method('classDefinitions')->willReturn(['logger' => 'App\\Logger']);

        static::assertSame(['logger' => 'App\\Logger'], $this->secure($inner)->classDefinitions());
    }

    /** @deprecated since 0.1.0-beta8: tests a deprecated method; removed with it in 1.0.0-RC1 */
    public function testClassDefinitionsRefuseAnInnerContainerThatCannotListThem(): void
    {
        $this->expectException(ContainerException::class);
        $this->expectExceptionMessage('cannot be compiled');

        $this->secure($this->createStub(ContainerInterface::class))->classDefinitions();
    }

    public function testAnEntryThatIsNotAnObjectIsAContainerFailure(): void
    {
        $inner = $this->createStub(PsrContainerInterface::class);
        $inner->method('get')->willReturn('a string');

        $this->expectException(ContainerException::class);
        $this->expectExceptionMessage('Entry "svc" resolved to string, not an object.');

        $this->secure($inner)->get('svc');
    }

    public function testTheContainerFailuresCarryTheContractsMarkers(): void
    {
        static::assertInstanceOf(ContainerExceptionInterface::class, new ContainerException('broken'));
        static::assertInstanceOf(NotFoundExceptionInterface::class, new NotFoundException('missing'));
    }

    /** @deprecated since 0.1.0-beta8: tests the deprecated serialize() (B15); removed with it in 1.0.0-RC1 */
    #[IgnoreDeprecations]
    public function testARefusalStillSerializes(): void
    {
        $this->expectUserDeprecationMessageMatches(
            '/RefusedServiceException::serialize\(\) is deprecated since 0\.1\.0-beta8/',
        );

        static::assertSame(
            ['message' => 'refused', 'code' => 403],
            new RefusedServiceException('refused', 403)->serialize(),
        );
    }

    private function secure(PsrContainerInterface $inner): SecureContainer
    {
        return new SecureContainer(
            $inner,
            $this->createStub(SecurityInterface::class),
            $this->createStub(SecurityContextInterface::class),
        );
    }
}
