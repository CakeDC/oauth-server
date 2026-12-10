<?php
declare(strict_types=1);

namespace CakeDC\OAuth\Server\Client;

use CakeDC\OAuth\Server\Event\ClientRegistered;
use CakeDC\OAuth\Server\Event\ClientRevoked;
use CakeDC\OAuth\Server\Event\ClientSecretRegenerated;
use CakeDC\OAuth\Server\Event\ClientUpdated;
use CakeDC\OAuth\Server\Exception\ClientNotEditableException;
use CakeDC\OAuth\Server\Exception\InvalidClientException;
use CakeDC\OAuth\Server\Exception\OAuthException;
use CakeDC\OAuth\Server\Resource\ResourceRegistry;
use CakeDC\OAuth\Server\Scope\Scopes;
use CakeDC\OAuth\Server\Storage\ClientRepositoryInterface;
use CakeDC\OAuth\Server\Support\Uuid;
use CakeDC\OAuth\Server\Token\TokenGenerator;
use CakeDC\OAuth\Server\Token\TokenRevoker;
use LogicException;
use Psr\Clock\ClockInterface;
use Psr\EventDispatcher\EventDispatcherInterface;
use SensitiveParameter;

/**
 * Registers clients: dynamically (RFC 7591) or by hand.
 */
final class ClientRegistrar
{
    private const MAX_REDIRECT_URIS = 10;

    /**
     * @internal Build it through the AuthorizationServer; its constructor may change in any 1.x release.
     * @param \CakeDC\OAuth\Server\Storage\ClientRepositoryInterface $clients Storage.
     * @param \CakeDC\OAuth\Server\Token\TokenGenerator $generator Ids and secrets.
     * @param \Psr\Clock\ClockInterface $clock Clock.
     * @param \CakeDC\OAuth\Server\Resource\ResourceRegistry $resources Known scopes.
     * @param \Psr\EventDispatcher\EventDispatcherInterface $events Events.
     * @param bool $allowPrivateSchemes Native clients may use private-use URI schemes.
     * @param \CakeDC\OAuth\Server\Token\TokenRevoker|null $revoker Ends the tokens of a revoked client.
     */
    public function __construct(
        private readonly ClientRepositoryInterface $clients,
        private readonly TokenGenerator $generator,
        private readonly ClockInterface $clock,
        private readonly ResourceRegistry $resources,
        private readonly EventDispatcherInterface $events,
        private readonly bool $allowPrivateSchemes = false,
        private readonly ?TokenRevoker $revoker = null,
    ) {
    }

    /**
     * Registers a client from RFC 7591 metadata.
     *
     * @param array<mixed> $metadata The registration request.
     * @return array{client: \CakeDC\OAuth\Server\Client\Client, secret: string|null}
     * @throws \CakeDC\OAuth\Server\Exception\OAuthException invalid_client_metadata or invalid_redirect_uri.
     */
    public function register(array $metadata): array
    {
        $declared = self::optionalString($metadata, 'application_type');
        if ($declared !== null && ApplicationType::tryFrom($declared) === null) {
            throw OAuthException::invalidClientMetadata("application_type must be 'web' or 'native'.");
        }
        $redirectUris = $metadata['redirect_uris'] ?? null;
        if (!is_array($redirectUris) || $redirectUris === [] || !array_is_list($redirectUris)) {
            throw OAuthException::invalidRedirectUri('redirect_uris must list at least one URI.');
        }
        if (count($redirectUris) > self::MAX_REDIRECT_URIS) {
            throw OAuthException::invalidRedirectUri(
                sprintf('Register at most %d redirect_uris.', self::MAX_REDIRECT_URIS),
            );
        }
        $applicationType = $declared !== null
            ? ApplicationType::from($declared)
            : self::inferredApplicationType($redirectUris);
        foreach ($redirectUris as $index => $uri) {
            $error = is_string($uri)
                ? RedirectUriMatcher::registrationError($uri, $applicationType, $this->allowPrivateSchemes)
                : 'must be a string';
            // RFC 9700 section 2.6: a client that says it is a web application registers https.
            if ($error === null && $declared === 'web' && self::scheme((string)$uri) === 'http') {
                $error = "must use https for a web client; loopback http needs application_type 'native'";
            }
            if ($error !== null) {
                throw OAuthException::invalidRedirectUri(sprintf('redirect_uris[%d] %s.', $index, $error));
            }
        }
        $method = ClientAuthMethod::tryFrom(
            self::optionalString($metadata, 'token_endpoint_auth_method') ?? ClientAuthMethod::SecretBasic->value,
        );
        if ($method === null) {
            throw OAuthException::invalidClientMetadata(
                "token_endpoint_auth_method must be 'none', 'client_secret_basic' or 'client_secret_post'.",
            );
        }
        $grantTypes = self::stringList($metadata, 'grant_types') ?? [GrantType::AUTHORIZATION_CODE];
        if (in_array(GrantType::CLIENT_CREDENTIALS, $grantTypes, true)) {
            throw OAuthException::invalidClientMetadata(
                'client_credentials clients are registered by an administrator.',
            );
        }
        foreach ($grantTypes as $grantType) {
            if (!in_array($grantType, [GrantType::AUTHORIZATION_CODE, GrantType::REFRESH_TOKEN], true)) {
                throw OAuthException::invalidClientMetadata(
                    sprintf("The grant type '%s' is not supported.", OAuthException::printable($grantType)),
                );
            }
        }
        if (!in_array(GrantType::AUTHORIZATION_CODE, $grantTypes, true)) {
            throw OAuthException::invalidClientMetadata('grant_types must include authorization_code.');
        }
        $responseTypes = self::stringList($metadata, 'response_types') ?? ['code'];
        if ($responseTypes !== ['code']) {
            throw OAuthException::invalidClientMetadata("response_types must be ['code'].");
        }
        $name = self::optionalString($metadata, 'client_name');
        if (
            $name !== null
            && (ClientMetadata::characterLength($name) > 255 || !ClientMetadata::isUsableName($name))
        ) {
            throw OAuthException::invalidClientMetadata(
                'client_name must have 1 to 255 visible characters, without control or invisible characters.',
            );
        }
        $scopes = null;
        $scope = self::optionalString($metadata, 'scope');
        if ($scope !== null) {
            try {
                $scopes = Scopes::parse($scope);
            } catch (OAuthException $e) {
                throw OAuthException::invalidClientMetadata($e->getMessage());
            }
            // offline_access is not a resource scope: it is requested per authorization, never stored.
            $scopes = array_values(array_diff($scopes, [Scopes::OFFLINE_ACCESS]));
            $known = $this->resources->allScopeNames();
            foreach ($scopes as $one) {
                if (!in_array($one, $known, true)) {
                    throw OAuthException::invalidClientMetadata(
                        sprintf("The scope '%s' does not exist.", OAuthException::printable($one)),
                    );
                }
            }
        }
        /** @var list<string> $redirectUris */
        $host = (string)parse_url($redirectUris[0], PHP_URL_HOST);
        $secret = $method === ClientAuthMethod::None ? null : $this->generator->clientSecret();
        $client = new Client(
            id: Uuid::v4(),
            clientId: $this->generator->clientId(),
            type: ClientType::Dynamic,
            applicationType: $applicationType,
            name: $name !== null ? trim($name) : ($host !== '' ? $host : 'Unnamed client'),
            redirectUris: $redirectUris,
            grantTypes: $grantTypes,
            authMethod: $method,
            createdAt: $this->clock->now(),
            secretHash: $secret === null ? null : TokenGenerator::hash($secret),
            scopes: $scopes,
            clientUri: self::optionalHttpsUrl($metadata, 'client_uri'),
            logoUri: self::optionalHttpsUrl($metadata, 'logo_uri'),
            metadata: self::storableMetadata($metadata),
        );
        $this->clients->saveClient($client);
        $this->events->dispatch(new ClientRegistered($client));

        return ['client' => $client, 'secret' => $secret];
    }

    /**
     * Registers a client by hand, for example from a command.
     *
     * @param string $name Display name.
     * @param array<mixed> $redirectUris Redirect URIs (strings); may be empty for client credentials only.
     * @param bool $confidential Whether it gets a secret.
     * @param list<string> $grantTypes Grant types.
     * @param list<string>|null $scopes Allowed scopes; null for any.
     * @param bool $allowIntrospection May call the introspection endpoint.
     * @param \CakeDC\OAuth\Server\Client\ApplicationType $applicationType Web or native.
     * @return array{client: \CakeDC\OAuth\Server\Client\Client, secret: string|null}
     * @throws \CakeDC\OAuth\Server\Exception\InvalidClientException With the field that failed; it is an InvalidArgumentException.
     */
    public function create(
        string $name,
        array $redirectUris,
        bool $confidential,
        array $grantTypes = [GrantType::AUTHORIZATION_CODE, GrantType::REFRESH_TOKEN],
        ?array $scopes = null,
        bool $allowIntrospection = false,
        ApplicationType $applicationType = ApplicationType::Web,
    ): array {
        $uris = $this->manualSettings(
            $name,
            $redirectUris,
            $confidential,
            $grantTypes,
            $scopes,
            $allowIntrospection,
            $applicationType,
        );
        $secret = $confidential ? $this->generator->clientSecret() : null;
        $client = new Client(
            id: Uuid::v4(),
            clientId: $this->generator->clientId(),
            type: ClientType::Registered,
            applicationType: $applicationType,
            name: trim($name),
            redirectUris: $uris,
            grantTypes: $grantTypes,
            authMethod: $confidential ? ClientAuthMethod::SecretBasic : ClientAuthMethod::None,
            createdAt: $this->clock->now(),
            secretHash: $secret === null ? null : TokenGenerator::hash($secret),
            scopes: $scopes,
            allowIntrospection: $allowIntrospection,
        );
        $this->clients->saveClient($client);
        $this->events->dispatch(new ClientRegistered($client));

        return ['client' => $client, 'secret' => $secret];
    }

    /**
     * Changes the name, redirect URIs, scopes and introspection of a client registered by hand.
     *
     * Everything else stays: ids, type, application type, authentication method, grant types, secret,
     * creation and last use, metadata. It starts from the stored client, not from $client, so a change
     * made meanwhile (a revocation, for one) is not undone.
     *
     * @param \CakeDC\OAuth\Server\Client\Client $client The client being edited; only its id is used.
     * @param string $name Display name.
     * @param array<mixed> $redirectUris Redirect URIs (strings).
     * @param list<string>|null $scopes Allowed scopes; null for any.
     * @param bool $allowIntrospection May call the introspection endpoint.
     * @return \CakeDC\OAuth\Server\Client\Client The stored client.
     * @throws \CakeDC\OAuth\Server\Exception\InvalidClientException With the field that failed.
     * @throws \CakeDC\OAuth\Server\Exception\ClientNotEditableException When it is gone, revoked or not registered by hand.
     */
    public function update(
        Client $client,
        string $name,
        array $redirectUris,
        ?array $scopes,
        bool $allowIntrospection,
    ): Client {
        $stored = $this->storedManualClient($client);
        $uris = $this->manualSettings(
            $name,
            $redirectUris,
            $stored->authMethod !== ClientAuthMethod::None,
            $stored->grantTypes,
            $scopes,
            $allowIntrospection,
            $stored->applicationType,
        );
        $updated = $stored->withManualSettings(trim($name), $uris, $scopes, $allowIntrospection);
        $this->clients->saveClient($updated);
        $this->events->dispatch(new ClientUpdated($updated, $stored));

        return $updated;
    }

    /**
     * Replaces the secret of a confidential client registered by hand.
     *
     * The old secret stops working at once; tokens already issued stay valid. The plaintext exists only in
     * the returned value, the store keeps its hash. It starts from the stored client, so a revocation made
     * meanwhile is not undone.
     *
     * @param \CakeDC\OAuth\Server\Client\Client $client The client; only its id is used.
     * @return array{client: \CakeDC\OAuth\Server\Client\Client, secret: string} The stored client and the new secret, shown once.
     * @throws \CakeDC\OAuth\Server\Exception\ClientNotEditableException When it is gone, revoked, public or not registered by hand.
     */
    public function regenerateSecret(Client $client): array
    {
        $stored = $this->storedManualClient($client);
        if ($stored->authMethod === ClientAuthMethod::None) {
            throw new ClientNotEditableException('A public client has no secret.');
        }
        $secret = $this->generator->clientSecret();
        $saved = $stored->withSecretHash(TokenGenerator::hash($secret));
        $this->clients->saveClient($saved);
        $this->events->dispatch(new ClientSecretRegenerated($saved));

        return ['client' => $saved, 'secret' => $secret];
    }

    /**
     * Revokes a client of any kind and ends all its tokens and pending codes.
     *
     * It starts from the stored client. A client already revoked keeps its first revocation time and only
     * has the tokens it still holds ended; ClientRevoked fires once, for the call that revoked it.
     *
     * @param \CakeDC\OAuth\Server\Client\Client $client The client; only its id is used.
     * @return int How many tokens were revoked.
     * @throws \CakeDC\OAuth\Server\Exception\ClientNotEditableException When it is gone.
     * @throws \LogicException When the registrar was built without a token revoker.
     */
    public function revoke(Client $client): int
    {
        if ($this->revoker === null) {
            throw new LogicException('This registrar was built without a token revoker.');
        }
        $stored = $this->clients->findClientById($client->id);
        if ($stored === null) {
            throw new ClientNotEditableException('The client does not exist any more.');
        }
        $revokedNow = !$stored->isRevoked();
        if ($revokedNow) {
            $stored = $stored->withRevokedAt($this->clock->now());
            $this->clients->saveClient($stored);
        }
        $count = $this->revoker->revokeAllForClient($stored);
        if ($revokedNow) {
            $this->events->dispatch(new ClientRevoked($stored, $count));
        }

        return $count;
    }

    /**
     * Reads the client again and makes sure an administrator may still change it.
     *
     * @throws \CakeDC\OAuth\Server\Exception\ClientNotEditableException
     */
    private function storedManualClient(Client $client): Client
    {
        $stored = $this->clients->findClientById($client->id);
        if ($stored === null) {
            throw new ClientNotEditableException('The client does not exist any more.');
        }
        if ($stored->type !== ClientType::Registered) {
            throw new ClientNotEditableException('Only clients registered by hand can be edited.');
        }
        if ($stored->isRevoked()) {
            throw new ClientNotEditableException('A revoked client cannot be edited.');
        }

        return $stored;
    }

    /**
     * Checks what a person typed for a client, the same way for every manual change.
     *
     * @param array<mixed> $redirectUris
     * @param array<mixed> $grantTypes
     * @param array<mixed>|null $scopes
     * @return list<string> The validated redirect URIs.
     * @throws \CakeDC\OAuth\Server\Exception\InvalidClientException
     */
    private function manualSettings(
        string $name,
        array $redirectUris,
        bool $confidential,
        array $grantTypes,
        ?array $scopes,
        bool $allowIntrospection,
        ApplicationType $applicationType,
    ): array {
        if (ClientMetadata::characterLength($name) > 255 || !ClientMetadata::isUsableName($name)) {
            throw new InvalidClientException(
                'The name must have 1 to 255 visible characters, without control or invisible characters.',
                InvalidClientException::FIELD_NAME,
            );
        }
        if ($scopes !== null) {
            $known = $this->resources->allScopeNames();
            foreach ($scopes as $one) {
                if (!in_array($one, $known, true)) {
                    throw new InvalidClientException(
                        sprintf('The scope "%s" does not exist.', $one),
                        InvalidClientException::FIELD_SCOPES,
                    );
                }
            }
        }
        if (count($redirectUris) > self::MAX_REDIRECT_URIS) {
            throw new InvalidClientException(
                sprintf('Register at most %d redirect URIs.', self::MAX_REDIRECT_URIS),
                InvalidClientException::FIELD_REDIRECT_URIS,
            );
        }
        foreach ($grantTypes as $grantType) {
            $known = [GrantType::AUTHORIZATION_CODE, GrantType::REFRESH_TOKEN, GrantType::CLIENT_CREDENTIALS];
            if (!in_array($grantType, $known, true)) {
                throw new InvalidClientException(
                    sprintf('Unknown grant type "%s".', $grantType),
                    InvalidClientException::FIELD_GRANT_TYPES,
                );
            }
        }
        if (!$confidential && (in_array(GrantType::CLIENT_CREDENTIALS, $grantTypes, true) || $allowIntrospection)) {
            throw new InvalidClientException(
                'Client credentials and introspection need a confidential client.',
                $allowIntrospection
                    ? InvalidClientException::FIELD_INTROSPECTION
                    : InvalidClientException::FIELD_GRANT_TYPES,
            );
        }
        if (in_array(GrantType::AUTHORIZATION_CODE, $grantTypes, true) && $redirectUris === []) {
            throw new InvalidClientException(
                'The authorization code grant needs at least one redirect URI.',
                InvalidClientException::FIELD_REDIRECT_URIS,
            );
        }
        $uris = [];
        foreach ($redirectUris as $uri) {
            if (!is_string($uri)) {
                throw new InvalidClientException(
                    'Every redirect URI must be a string.',
                    InvalidClientException::FIELD_REDIRECT_URIS,
                );
            }
            $error = RedirectUriMatcher::registrationError($uri, $applicationType, true);
            if ($error !== null) {
                throw new InvalidClientException(
                    sprintf('The redirect URI "%s" %s.', $uri, $error),
                    InvalidClientException::FIELD_REDIRECT_URIS,
                    $uri,
                );
            }
            $uris[] = $uri;
        }

        return $uris;
    }

    /**
     * The RFC 7591 registration response body.
     *
     * @return array<string, mixed>
     */
    public static function registrationResponse(Client $client, #[SensitiveParameter] ?string $secret): array
    {
        $body = [
            'client_id' => $client->clientId,
            'client_id_issued_at' => $client->createdAt->getTimestamp(),
            'client_name' => $client->name,
            'redirect_uris' => $client->redirectUris,
            'grant_types' => $client->grantTypes,
            'response_types' => ['code'],
            'token_endpoint_auth_method' => $client->authMethod->value,
            'application_type' => $client->applicationType->value,
        ];
        if ($secret !== null) {
            $body['client_secret'] = $secret;
            $body['client_secret_expires_at'] = 0;
        }
        if ($client->scopes !== null) {
            $body['scope'] = Scopes::format($client->scopes);
        }
        if ($client->clientUri !== null) {
            $body['client_uri'] = $client->clientUri;
        }
        if ($client->logoUri !== null) {
            $body['logo_uri'] = $client->logoUri;
        }

        return $body;
    }

    /**
     * The application type of a registration that omits `application_type`: native when no redirect URI
     * is https (only loopback http or private-use schemes, which is what MCP clients such as editors and
     * command line tools register), otherwise web. Metadata documents follow a similar rule.
     *
     * @param array<mixed> $redirectUris The registered redirect URIs.
     */
    private static function inferredApplicationType(array $redirectUris): ApplicationType
    {
        foreach ($redirectUris as $uri) {
            if (!is_string($uri) || self::scheme($uri) === 'https') {
                return ApplicationType::Web;
            }
        }

        return ApplicationType::Native;
    }

    /**
     * The lowercase scheme of $uri, or an empty string.
     */
    private static function scheme(string $uri): string
    {
        return strtolower((string)parse_url($uri, PHP_URL_SCHEME));
    }

    /**
     * A string member, or null when absent.
     *
     * @param array<mixed> $metadata Metadata.
     * @throws \CakeDC\OAuth\Server\Exception\OAuthException
     */
    private static function optionalString(array $metadata, string $key): ?string
    {
        $value = $metadata[$key] ?? null;
        if ($value !== null && !is_string($value)) {
            throw OAuthException::invalidClientMetadata(sprintf('%s must be a string.', $key));
        }

        return $value;
    }

    /**
     * A list of strings, or null when absent.
     *
     * @param array<mixed> $metadata Metadata.
     * @return list<string>|null
     * @throws \CakeDC\OAuth\Server\Exception\OAuthException
     */
    private static function stringList(array $metadata, string $key): ?array
    {
        $value = $metadata[$key] ?? null;
        if ($value === null) {
            return null;
        }
        if (!is_array($value) || !array_is_list($value) || array_filter($value, 'is_string') !== $value) {
            throw OAuthException::invalidClientMetadata(sprintf('%s must be a list of strings.', $key));
        }

        /** @var list<string> $value */
        return $value;
    }

    /**
     * An https URL member, or null when absent.
     *
     * @param array<mixed> $metadata Metadata.
     * @throws \CakeDC\OAuth\Server\Exception\OAuthException
     */
    private static function optionalHttpsUrl(array $metadata, string $key): ?string
    {
        $value = self::optionalString($metadata, $key);
        if ($value !== null && !ClientMetadata::isDisplayableHttpsUrl($value)) {
            throw OAuthException::invalidClientMetadata(sprintf('%s must be an https URL.', $key));
        }

        return $value;
    }

    /**
     * The metadata with string keys, for storage, without members the server issues itself.
     *
     * @param array<mixed> $metadata Metadata.
     * @return array<string, mixed>
     */
    private static function storableMetadata(array $metadata): array
    {
        $issued = [
            'client_id', 'client_secret', 'client_id_issued_at', 'client_secret_expires_at',
            'registration_access_token',
        ];
        $result = [];
        foreach ($metadata as $key => $value) {
            if (!in_array((string)$key, $issued, true)) {
                $result[(string)$key] = $value;
            }
        }

        return $result;
    }
}
