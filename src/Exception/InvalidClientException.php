<?php
declare(strict_types=1);

namespace CakeDC\OAuth\Server\Exception;

use InvalidArgumentException;

/**
 * A client the application asked for is not valid, and which field made it so.
 *
 * It is an InvalidArgumentException, so code that catches that keeps working; an admin page reads
 * `$field` (and `$redirectUri` for one failing redirect URI) to show the message next to the input.
 */
final class InvalidClientException extends InvalidArgumentException
{
    public const FIELD_NAME = 'name';
    public const FIELD_REDIRECT_URIS = 'redirectUris';
    public const FIELD_SCOPES = 'scopes';
    public const FIELD_GRANT_TYPES = 'grantTypes';
    public const FIELD_INTROSPECTION = 'introspection';

    /**
     * @param string $message What is wrong, for the person managing clients.
     * @param string $field One of the FIELD_* constants.
     * @param string|null $redirectUri The redirect URI that failed, when one in particular did.
     */
    public function __construct(
        string $message,
        public readonly string $field,
        public readonly ?string $redirectUri = null,
    ) {
        parent::__construct($message);
    }
}
