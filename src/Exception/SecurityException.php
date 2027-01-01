<?php

declare(strict_types=1);

namespace Waffle\Commons\Security\Exception;

use Exception;
use Waffle\Commons\Contracts\Security\Exception\SecurityExceptionInterface;

final class SecurityException extends Exception implements SecurityExceptionInterface
{
    public function __construct(string $message = '', int $code = 0, ?\Throwable $previous = null)
    {
        parent::__construct($message, $code, $previous);
    }

    /**
     * @return array{message: string, code: int}
     *
     * @deprecated since 0.1.0-beta8: read getMessage() and getCode(); removed in 1.0.0-RC1
     */
    #[\Override]
    #[\Deprecated(message: 'read getMessage() and getCode()', since: '0.1.0-beta8')]
    public function serialize(): array
    {
        return [
            'message' => $this->getMessage(),
            'code' => $this->getCode(),
        ];
    }
}
