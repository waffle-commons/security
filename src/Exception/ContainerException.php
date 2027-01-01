<?php

declare(strict_types=1);

namespace Waffle\Commons\Security\Exception;

use RuntimeException;
use Waffle\Commons\Contracts\Container\Exception\ContainerExceptionInterface;

/**
 * The secure container could not build, register or hand out an entry, or its inner container cannot do what was
 * asked (lock, compile). Catch the contracts' ContainerExceptionInterface, not this class (D-078).
 */
class ContainerException extends RuntimeException implements ContainerExceptionInterface {}
