<?php

declare(strict_types=1);

namespace Waffle\Commons\Security\Exception;

use Waffle\Commons\Contracts\Security\Exception\SecurityExceptionInterface;

/**
 * The secure container refused a service its security analysis rejected (B8).
 *
 * {@see \Waffle\Commons\Security\Container\SecureContainer::get()} throws it with the analysis failure's message and
 * code, and that failure as its previous exception. It is both a container failure, the only kind the container
 * contract's get() lists, and a security denial: a handler catching either marker sees it.
 */
final class RefusedServiceException extends ContainerException implements SecurityExceptionInterface
{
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
