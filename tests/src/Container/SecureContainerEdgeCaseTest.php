<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Security\Container;

use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerExceptionInterface;
use Psr\Container\ContainerInterface as PsrContainerInterface;
use Psr\Container\NotFoundExceptionInterface;
use RuntimeException;
use Throwable;
use TypeError;
use Waffle\Commons\Contracts\Auth\SecurityContextInterface;
use Waffle\Commons\Contracts\Security\SecurityInterface;
use Waffle\Commons\Security\Container\SecureContainer;
use Waffle\Commons\Security\Exception\ContainerException;
use Waffle\Commons\Security\Exception\NotFoundException;

#[CoversClass(SecureContainer::class)]
#[AllowMockObjectsWithoutExpectations]
class SecureContainerEdgeCaseTest extends TestCase
{
    public function testSetThrowsExceptionIfInnerContainerDoesNotSupportSet(): void
    {
        // PsrContainerInterface does not have set method.
        // We create an anonymous class implementing ONLY PsrContainerInterface
        $inner = new class implements PsrContainerInterface {
            public function get(string $id) {}

            public function has(string $id): bool
            {
                return false;
            }
        };

        $security = $this->createMock(SecurityInterface::class);
        $container = new SecureContainer($inner, $security, $this->createStub(SecurityContextInterface::class));

        $this->expectException(ContainerException::class);
        $this->expectExceptionMessage("The inner container does not support mutable 'set' operations.");

        $container->set('id', new \stdClass());
    }

    /** @return iterable<string, array{Throwable, class-string<Throwable>}> */
    public static function innerFailures(): iterable
    {
        yield 'not found' => [
            new class('missing', 3) extends RuntimeException implements NotFoundExceptionInterface {},
            NotFoundException::class,
        ];
        yield 'container error' => [
            new class('broken', 4) extends RuntimeException implements ContainerExceptionInterface {},
            ContainerException::class,
        ];
        yield 'any throwable' => [new TypeError('bad type', 5), ContainerException::class];
    }

    /** @param class-string<Throwable> $expected */
    #[DataProvider('innerFailures')]
    public function testGetChainsTheInnerFailureAsThePreviousException(Throwable $cause, string $expected): void
    {
        $inner = $this->createStub(PsrContainerInterface::class);
        $inner->method('get')->willThrowException($cause);
        $container = new SecureContainer(
            $inner,
            $this->createStub(SecurityInterface::class),
            $this->createStub(SecurityContextInterface::class),
        );

        try {
            $container->get('service');
            static::fail('The inner failure must surface.');
        } catch (Throwable $e) {
            static::assertInstanceOf($expected, $e);
            static::assertSame($cause->getMessage(), $e->getMessage());
            static::assertSame($cause->getCode(), $e->getCode());
            static::assertSame($cause, $e->getPrevious());
        }
    }
}
