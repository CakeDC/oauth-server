<?php
declare(strict_types=1);

namespace CakeDC\OAuth\Server\Event;

use CakeDC\OAuth\Server\Client\Client;

/**
 * A client was revoked. Its tokens were revoked with it; each batch also fires TokenRevoked.
 */
final class ClientRevoked
{
    /**
     * @param \CakeDC\OAuth\Server\Client\Client $client The client, now revoked.
     * @param int $tokens How many tokens this revocation ended.
     */
    public function __construct(public readonly Client $client, public readonly int $tokens)
    {
    }
}
