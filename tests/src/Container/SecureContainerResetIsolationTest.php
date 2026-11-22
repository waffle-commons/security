<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Security\Container;

use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface as PsrContainerInterface;
use RuntimeException;
use Waffle\Commons\Contracts\Auth\SecurityContextInterface;
use Waffle\Commons\Contracts\Security\SecurityInterface;
use Waffle\Commons\Contracts\Service\ResettableInterface;
use Waffle\Commons\Security\Container\SecureContainer;

/**
 * One throwing reset step must not stop the cascade: the inner container and every resettable instance the
 * decorator holds are all reset, and the first failure is rethrown once every step has run.
 */
final class SecureContainerResetIsolationTest extends TestCase
{
    public function testAThrowingInnerResetDoesNotSkipTheDecoratorInstances(): void
    {
        $innerFailure = new RuntimeException('inner reset failed');
        $instanceFailure = new RuntimeException('instance reset failed');
        $after = $this->recordingService();

        $container = new SecureContainer(
            $this->throwingInner($innerFailure),
            $this->createStub(SecurityInterface::class),
            $this->createStub(SecurityContextInterface::class),
            [
                'svc.throwing' => $this->throwingService($instanceFailure),
                'svc.after' => $after,
            ],
        );

        $caught = null;
        try {
            $container->reset();
        } catch (RuntimeException $exception) {
            $caught = $exception;
        }

        static::assertSame($innerFailure, $caught, 'reset() must rethrow the first failure.');
        static::assertSame(1, $after->resets, 'An instance after a throwing reset step must still be reset.');
    }

    public function testAThrowingInstanceResetDoesNotSkipTheInstancesAfterIt(): void
    {
        $failure = new RuntimeException('instance reset failed');
        $after = $this->recordingService();
        $inner = $this->recordingInner();

        $container = new SecureContainer(
            $inner,
            $this->createStub(SecurityInterface::class),
            $this->createStub(SecurityContextInterface::class),
            [
                'svc.throwing' => $this->throwingService($failure),
                'svc.after' => $after,
            ],
        );

        $caught = null;
        try {
            $container->reset();
        } catch (RuntimeException $exception) {
            $caught = $exception;
        }

        static::assertSame($failure, $caught);
        static::assertSame(1, $inner->resets);
        static::assertSame(1, $after->resets);
    }

    public function testResetWithoutFailureThrowsNothing(): void
    {
        $service = $this->recordingService();
        $inner = $this->recordingInner();

        $container = new SecureContainer(
            $inner,
            $this->createStub(SecurityInterface::class),
            $this->createStub(SecurityContextInterface::class),
            ['svc' => $service, 'plain' => new \stdClass()],
        );

        $container->reset();
        $container->reset();

        static::assertSame(2, $inner->resets);
        static::assertSame(2, $service->resets);
    }

    private function throwingInner(RuntimeException $exception): PsrContainerInterface&ResettableInterface
    {
        return new readonly class($exception) implements PsrContainerInterface, ResettableInterface {
            public function __construct(
                private RuntimeException $exception,
            ) {}

            #[\Override]
            public function get(string $id): object
            {
                throw $this->exception;
            }

            #[\Override]
            public function has(string $id): bool
            {
                return false;
            }

            #[\Override]
            public function reset(): void
            {
                throw $this->exception;
            }
        };
    }

    /** @return PsrContainerInterface&ResettableInterface&object{resets: int} */
    private function recordingInner(): object
    {
        return new class implements PsrContainerInterface, ResettableInterface {
            public int $resets = 0;

            #[\Override]
            public function get(string $id): object
            {
                return new \stdClass();
            }

            #[\Override]
            public function has(string $id): bool
            {
                return false;
            }

            #[\Override]
            public function reset(): void
            {
                $this->resets++;
            }
        };
    }

    private function throwingService(RuntimeException $exception): ResettableInterface
    {
        return new readonly class($exception) implements ResettableInterface {
            public function __construct(
                private RuntimeException $exception,
            ) {}

            #[\Override]
            public function reset(): void
            {
                throw $this->exception;
            }
        };
    }

    /** @return ResettableInterface&object{resets: int} */
    private function recordingService(): object
    {
        return new class implements ResettableInterface {
            public int $resets = 0;

            #[\Override]
            public function reset(): void
            {
                $this->resets++;
            }
        };
    }
}
