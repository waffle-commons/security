<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Security\Exception;

use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\IgnoreDeprecations;
use PHPUnit\Framework\TestCase;
use Waffle\Commons\Security\Exception\SecurityException;

#[CoversClass(SecurityException::class)]
#[AllowMockObjectsWithoutExpectations]
class SecurityExceptionCoverageTest extends TestCase
{
    /** @deprecated since 0.1.0-beta8: tests the deprecated serialize() (B15); removed with it in 1.0.0-RC1 */
    #[IgnoreDeprecations]
    public function testSerializeReturnsArray(): void
    {
        $this->expectUserDeprecationMessageMatches(
            '/SecurityException::serialize\(\) is deprecated since 0\.1\.0-beta8/',
        );

        $exception = new SecurityException('Test Message', 123);
        $expected = [
            'message' => 'Test Message',
            'code' => 123,
        ];

        static::assertSame($expected, $exception->serialize());
    }
}
