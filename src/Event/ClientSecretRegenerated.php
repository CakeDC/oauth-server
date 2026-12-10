<?php
declare(strict_types=1);

namespace CakeDC\OAuth\Server\Event;

use CakeDC\OAuth\Server\Client\Client;

/**
 * An administrator replaced the secret of a client. The event never carries the secret itself.
 */
final class ClientSecretRegenerated
{
    /**
     * @param \CakeDC\OAuth\Server\Client\Client $client The client with its new secret hash.
     */
    public function __construct(public readonly Client $client)
    {
    }
}
