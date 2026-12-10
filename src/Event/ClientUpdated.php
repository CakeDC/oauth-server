<?php
declare(strict_types=1);

namespace CakeDC\OAuth\Server\Event;

use CakeDC\OAuth\Server\Client\Client;

/**
 * An administrator changed the settings of a client registered by hand.
 */
final class ClientUpdated
{
    /**
     * @param \CakeDC\OAuth\Server\Client\Client $client The client as it is now.
     * @param \CakeDC\OAuth\Server\Client\Client $previous The client as it was stored before the change.
     */
    public function __construct(public readonly Client $client, public readonly Client $previous)
    {
    }
}
