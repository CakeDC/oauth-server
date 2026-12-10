<?php
declare(strict_types=1);

namespace CakeDC\OAuth\Server\Exception;

use DomainException;

/**
 * A client cannot be changed by hand: it is not stored any more, was not registered by hand, or is revoked.
 */
final class ClientNotEditableException extends DomainException
{
}
