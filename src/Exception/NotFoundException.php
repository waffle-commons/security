<?php

declare(strict_types=1);

namespace Waffle\Commons\Security\Exception;

use RuntimeException;
use Waffle\Commons\Contracts\Container\Exception\NotFoundExceptionInterface;

/**
 * No entry is registered under the id, and it names no class the inner container can autowire. Catch the contracts'
 * NotFoundExceptionInterface, not this class (D-078).
 */
class NotFoundException extends RuntimeException implements NotFoundExceptionInterface {}
