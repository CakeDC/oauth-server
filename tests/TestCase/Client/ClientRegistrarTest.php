<?php
declare(strict_types=1);

namespace CakeDC\OAuth\Server\Test\TestCase\Client;

use CakeDC\OAuth\Server\Client\ApplicationType;
use CakeDC\OAuth\Server\Client\Client;
use CakeDC\OAuth\Server\Client\ClientAuthMethod;
use CakeDC\OAuth\Server\Client\ClientRegistrar;
use CakeDC\OAuth\Server\Client\ClientType;
use CakeDC\OAuth\Server\Config\Lifetimes;
use CakeDC\OAuth\Server\Event\ClientRegistered;
use CakeDC\OAuth\Server\Event\ClientRevoked;
use CakeDC\OAuth\Server\Event\ClientSecretRegenerated;
use CakeDC\OAuth\Server\Event\ClientUpdated;
use CakeDC\OAuth\Server\Event\TokenRevoked;
use CakeDC\OAuth\Server\Exception\ClientNotEditableException;
use CakeDC\OAuth\Server\Exception\InvalidClientException;
use CakeDC\OAuth\Server\Exception\OAuthException;
use CakeDC\OAuth\Server\Grant\AuthorizationCode;
use CakeDC\OAuth\Server\Owner\SubjectType;
use CakeDC\OAuth\Server\Storage\InMemory\InMemoryStorage;
use CakeDC\OAuth\Server\Support\Uuid;
use CakeDC\OAuth\Server\Test\Support\Fixtures;
use CakeDC\OAuth\Server\Test\Support\RecordingEventDispatcher;
use CakeDC\OAuth\Server\Testing\FrozenClock;
use CakeDC\OAuth\Server\Token\TokenGenerator;
use CakeDC\OAuth\Server\Token\TokenIssuer;
use CakeDC\OAuth\Server\Token\TokenRevoker;
use DateTimeImmutable;
use InvalidArgumentException;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class ClientRegistrarTest extends TestCase
{
    private InMemoryStorage $storage;

    private RecordingEventDispatcher $events;

    private ClientRegistrar $registrar;

    protected function setUp(): void
    {
        $this->storage = new InMemoryStorage();
        $this->events = new RecordingEventDispatcher();
        $this->registrar = new ClientRegistrar(
            $this->storage,
            new TokenGenerator('test'),
            new FrozenClock(),
            Fixtures::resources(),
            $this->events,
        );
    }

    public function testRegistersAPublicClientLikeClaudeDoes(): void
    {
        $result = $this->registrar->register([
            'client_name' => 'Claude',
            'redirect_uris' => ['https://claude.ai/api/mcp/auth_callback'],
            'grant_types' => ['authorization_code', 'refresh_token'],
            'response_types' => ['code'],
            'token_endpoint_auth_method' => 'none',
        ]);

        $client = $result['client'];
        $this->assertNull($result['secret']);
        $this->assertSame(ClientType::Dynamic, $client->type);
        $this->assertSame(ApplicationType::Web, $client->applicationType);
        $this->assertTrue($client->isPublic());
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $client->clientId);
        $this->assertSame($client->id, $this->storage->findClientByClientId($client->clientId)?->id);
        $this->assertCount(1, $this->events->ofType(ClientRegistered::class));

        $body = ClientRegistrar::registrationResponse($client, null);
        $this->assertSame($client->clientId, $body['client_id']);
        $this->assertSame(1767225600, $body['client_id_issued_at']);
        $this->assertSame('none', $body['token_endpoint_auth_method']);
        $this->assertSame(['code'], $body['response_types']);
        $this->assertArrayNotHasKey('client_secret', $body);
    }

    public function testTheLimitIs255CharactersNotBytes(): void
    {
        $name = str_repeat("\u{3042}", 255);

        $result = $this->registrar->register(['client_name' => $name, 'redirect_uris' => ['https://app.example.com/cb']]);

        $this->assertSame($name, $result['client']->name);
    }

    public function testANameThatLooksLikeAHostStillRegistersBecauseThePageDoesNotHeadlineIt(): void
    {
        foreach (['claude.ai', 'www.example.com', 'Node.js client', '203.0.113.5'] as $name) {
            $result = $this->registrar->register(['client_name' => $name, 'redirect_uris' => ['https://app.example.com/cb']]);

            $this->assertSame($name, $result['client']->name);
        }
    }

    public function testFourByteCharactersAtTheLimitRegister(): void
    {
        $name = str_repeat("\u{1F680}", 255);

        $result = $this->registrar->register(['client_name' => $name, 'redirect_uris' => ['https://app.example.com/cb']]);

        $this->assertSame($name, $result['client']->name);
        $this->assertSame(1020, strlen($result['client']->name));
    }

    public function testNamesWithPunctuationAndSpacesStillRegister(): void
    {
        foreach (['Claude Code (work)', 'Mr. Smith', "\u{c9}clair \u{1F680}", 'Acme, Inc.', "\u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}"] as $name) {
            $result = $this->registrar->register(['client_name' => $name, 'redirect_uris' => ['https://app.example.com/cb']]);

            $this->assertSame($name, $result['client']->name);
        }
    }

    public function testHandMadeClientsAreCheckedForInvisibleCharactersAndLength(): void
    {
        foreach (["a\u{202E}b", "\u{200B}", str_repeat("\u{3042}", 256)] as $name) {
            try {
                $this->registrar->create($name, ['https://app.example.com/cb'], false);
                $this->fail('Created');
            } catch (InvalidArgumentException) {
                $this->assertTrue(true);
            }
        }
        $this->registrar->create(str_repeat("\u{3042}", 255), ['https://app.example.com/cb'], false);
    }

    public function testDefaultsToAConfidentialClientWithASecret(): void
    {
        $result = $this->registrar->register(['redirect_uris' => ['https://app.example.com/cb']]);

        $this->assertSame(ClientAuthMethod::SecretBasic, $result['client']->authMethod);
        $this->assertNotNull($result['secret']);
        $this->assertStringStartsWith('test_cs_', $result['secret']);
        $this->assertSame(TokenGenerator::hash($result['secret']), $result['client']->secretHash);
        $this->assertSame('app.example.com', $result['client']->name);
        $this->assertSame(['authorization_code'], $result['client']->grantTypes);

        $body = ClientRegistrar::registrationResponse($result['client'], $result['secret']);
        $this->assertSame($result['secret'], $body['client_secret']);
        $this->assertSame(0, $body['client_secret_expires_at']);
    }

    public function testNativeClientsMayUseLoopbackAndPrivateSchemes(): void
    {
        $result = $this->registrar(true)->register([
            'application_type' => 'native',
            'redirect_uris' => ['http://127.0.0.1/callback', 'com.example.app:/oauth'],
            'token_endpoint_auth_method' => 'none',
            'scope' => 'content:read api',
        ]);

        $this->assertSame(ApplicationType::Native, $result['client']->applicationType);
        $this->assertSame(['content:read', 'api'], $result['client']->scopes);
    }

    /**
     * @return array<string, array{array<string, mixed>, string, string}>
     */
    public static function invalid(): array
    {
        $ok = ['redirect_uris' => ['https://app.example.com/cb']];

        return [
            'no redirect' => [[], 'invalid_redirect_uri', 'redirect_uris'],
            'web private scheme' => [
                ['application_type' => 'web', 'redirect_uris' => ['cursor://x/cb']],
                'invalid_redirect_uri',
                'redirect_uris[0]',
            ],
            'remote http' => [['redirect_uris' => ['http://app.example.com/cb']], 'invalid_redirect_uri', 'http'],
            // RFC 9700 section 2.6 and the spec: loopback http is for native clients.
            'web loopback http' => [
                ['application_type' => 'web', 'redirect_uris' => ['https://app.example.com/cb', 'http://127.0.0.1:1234/cb']],
                'invalid_redirect_uri',
                'redirect_uris[1]',
            ],
            'explicit web loopback http' => [
                ['application_type' => 'web', 'redirect_uris' => ['http://localhost/cb']],
                'invalid_redirect_uri',
                'native',
            ],
            'native private scheme by default' => [
                ['application_type' => 'native', 'redirect_uris' => ['com.example.app:/cb']],
                'invalid_redirect_uri',
                'not allowed',
            ],
            'too many' => [['redirect_uris' => array_fill(0, 11, 'https://a.example/cb')], 'invalid_redirect_uri', '10'],
            'bad app type' => [$ok + ['application_type' => 'tv'], 'invalid_client_metadata', 'application_type'],
            'client credentials' => [$ok + ['grant_types' => ['client_credentials']], 'invalid_client_metadata', 'client_credentials'],
            'no code grant' => [$ok + ['grant_types' => ['refresh_token']], 'invalid_client_metadata', 'authorization_code'],
            'implicit' => [$ok + ['response_types' => ['token']], 'invalid_client_metadata', 'response_types'],
            'bad method' => [$ok + ['token_endpoint_auth_method' => 'private_key_jwt'], 'invalid_client_metadata', 'token_endpoint_auth_method'],
            'unknown scope' => [$ok + ['scope' => 'admin'], 'invalid_client_metadata', 'admin'],
            'http logo' => [$ok + ['logo_uri' => 'http://app.example.com/logo.png'], 'invalid_client_metadata', 'logo_uri'],
            'control chars' => [$ok + ['client_name' => "Evil\nApp"], 'invalid_client_metadata', 'client_name'],
            'scope syntax' => [$ok + ['scope' => 'a"b'], 'invalid_client_metadata', 'scope'],
            'blank logo host' => [$ok + ['logo_uri' => 'https://'], 'invalid_client_metadata', 'logo_uri'],
            'encoded client_uri host' => [$ok + ['client_uri' => 'https://%65xample.com'], 'invalid_client_metadata', 'client_uri'],
            'long name' => [$ok + ['client_name' => str_repeat('n', 256)], 'invalid_client_metadata', 'client_name'],
            'long multibyte name' => [$ok + ['client_name' => str_repeat("\u{3042}", 256)], 'invalid_client_metadata', 'client_name'],
            'right-to-left override' => [$ok + ['client_name' => "Claude\u{202E}pp"], 'invalid_client_metadata', 'client_name'],
            'zero width space' => [$ok + ['client_name' => "Cla\u{200B}ude"], 'invalid_client_metadata', 'client_name'],
            'only a no-break space' => [$ok + ['client_name' => "\u{00A0}"], 'invalid_client_metadata', 'client_name'],
            'only format characters' => [$ok + ['client_name' => "\u{200B}\u{200D}\u{2060}"], 'invalid_client_metadata', 'client_name'],
            'only a filler' => [$ok + ['client_name' => "\u{3164}"], 'invalid_client_metadata', 'client_name'],
            'a bidi isolate' => [$ok + ['client_name' => "a\u{2066}b"], 'invalid_client_metadata', 'client_name'],
        ];
    }

    #[DataProvider('invalid')]
    public function testRejectsInvalidMetadata(array $metadata, string $error, string $message): void
    {
        try {
            $this->registrar->register($metadata);
            $this->fail('Registered');
        } catch (OAuthException $e) {
            $this->assertSame($error, $e->error);
            $this->assertStringContainsString($message, $e->getMessage());
        }
        $this->assertSame([], $this->storage->findClients());
    }

    public function testCreatesRegisteredClientsByHand(): void
    {
        $result = $this->registrar->create(
            'Reporting job',
            [],
            true,
            ['client_credentials'],
            ['api'],
            true,
        );

        $client = $result['client'];
        $this->assertSame(ClientType::Registered, $client->type);
        $this->assertTrue($client->allowsGrant('client_credentials'));
        $this->assertTrue($client->allowIntrospection);
        $this->assertNotNull($result['secret']);
    }

    public function testHandMadeClientsFollowTheSameRules(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('confidential');

        $this->registrar->create('Bad', ['https://a.example/cb'], false, ['client_credentials']);
    }

    public function testOfflineAccessIsNotStoredAsAClientScope(): void
    {
        $result = $this->registrar->register([
            'redirect_uris' => ['https://app.example.com/cb'],
            'scope' => 'content:read offline_access',
        ]);

        $this->assertSame(['content:read'], $result['client']->scopes);
    }

    public function testSuppliedCredentialsAreIgnoredAndNotStored(): void
    {
        $result = $this->registrar->register([
            'redirect_uris' => ['https://app.example.com/cb'],
            'client_id' => 'chosen',
            'client_secret' => 'chosen-secret',
            'client_id_issued_at' => 1,
            'registration_access_token' => 'x',
        ]);

        $client = $result['client'];
        $this->assertNotSame('chosen', $client->clientId);
        $this->assertNotSame(TokenGenerator::hash('chosen-secret'), $client->secretHash);
        $this->assertSame(['redirect_uris' => ['https://app.example.com/cb']], $client->metadata);
    }

    public function testRegistersClientSecretPost(): void
    {
        $result = $this->registrar->register([
            'redirect_uris' => ['https://app.example.com/cb'],
            'token_endpoint_auth_method' => 'client_secret_post',
        ]);

        $this->assertSame(ClientAuthMethod::SecretPost, $result['client']->authMethod);
        $this->assertNotNull($result['secret']);
    }

    /**
     * @return array<string, array{array<string, mixed>, string}>
     */
    public static function invalidCreate(): array
    {
        return [
            'unknown scope' => [['name' => 'A', 'scopes' => ['admin']], 'admin'],
            'control chars' => [['name' => "A\nB"], 'control'],
            'too many uris' => [['name' => 'A', 'uris' => array_fill(0, 11, 'https://a.example/cb')], 'at most 10'],
            'non string uri' => [['name' => 'A', 'uris' => [42]], 'string'],
        ];
    }

    /**
     * @param array<string, mixed> $args
     */
    #[DataProvider('invalidCreate')]
    public function testCreateFollowsTheRegistrationRules(array $args, string $message): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        $this->registrar->create($args['name'], $args['uris'] ?? ['https://a.example/cb'], true, scopes: $args['scopes'] ?? null);
    }

    public function testCreateAllowsPrivateSchemesForNativeAdminClients(): void
    {
        $result = $this->registrar->create(
            'Desktop',
            ['cursor://anysphere.cursor/oauth', 'myapp:/oauth'],
            false,
            applicationType: ApplicationType::Native,
        );

        $this->assertSame(['cursor://anysphere.cursor/oauth', 'myapp:/oauth'], $result['client']->redirectUris);
    }

    public function testCreateStillAcceptsLoopbackHttpForWebClients(): void
    {
        // The web-only rule is about self-registration; an administrator chooses on purpose.
        $result = $this->registrar->create('Local tool', ['http://127.0.0.1/callback'], false);

        $this->assertSame(['http://127.0.0.1/callback'], $result['client']->redirectUris);
    }

    public function testPrivateSchemesAreRefusedForNativeRegistrationsByDefault(): void
    {
        try {
            $this->registrar->register(['application_type' => 'native', 'redirect_uris' => ['com.example.app:/oauth']]);
            $this->fail('Registered');
        } catch (OAuthException $e) {
            $this->assertSame('invalid_redirect_uri', $e->error);
            $this->assertStringContainsString('not allowed', $e->getMessage());
        }
        $this->assertSame([], $this->storage->findClients());
    }

    public function testEnabledPrivateSchemesAcceptAnySchemeThatIsNotDangerous(): void
    {
        $registrar = $this->registrar(true);

        foreach (['cursor://anysphere.cursor/oauth', 'myapp:/cb', 'com.example.app:/cb'] as $uri) {
            $result = $registrar->register(['application_type' => 'native', 'redirect_uris' => [$uri]]);
            $this->assertSame([$uri], $result['client']->redirectUris, $uri);
        }
        try {
            $registrar->register(['application_type' => 'native', 'redirect_uris' => ['javascript:alert(1)']]);
            $this->fail('Registered a javascript: URI');
        } catch (OAuthException $e) {
            $this->assertSame('invalid_redirect_uri', $e->error);
        }
    }

    public function testLoopbackOnlyRegistrationsWithoutApplicationTypeAreNative(): void
    {
        // What MCP clients (Inspector, VS Code, Claude Code's fallback) send.
        $result = $this->registrar->register([
            'client_name' => 'MCP Inspector',
            'redirect_uris' => ['http://localhost:6274/oauth/callback', 'http://127.0.0.1/callback'],
            'token_endpoint_auth_method' => 'none',
        ]);

        $this->assertSame(ApplicationType::Native, $result['client']->applicationType);
        $this->assertSame('native', ClientRegistrar::registrationResponse($result['client'], null)['application_type']);
    }

    public function testPrivateSchemeRegistrationsWithoutApplicationTypeAreNative(): void
    {
        $result = $this->registrar(true)->register([
            'client_name' => 'Cursor',
            'redirect_uris' => ['cursor://anysphere.cursor/oauth', 'http://127.0.0.1/callback'],
            'token_endpoint_auth_method' => 'none',
        ]);

        $this->assertSame(ApplicationType::Native, $result['client']->applicationType);
    }

    public function testMixedRegistrationsWithoutApplicationTypeStayWebAndKeepLoopback(): void
    {
        $result = $this->registrar->register([
            'redirect_uris' => ['https://app.example.com/cb', 'http://127.0.0.1/cb'],
        ]);

        $this->assertSame(ApplicationType::Web, $result['client']->applicationType);
        $this->assertSame(['https://app.example.com/cb', 'http://127.0.0.1/cb'], $result['client']->redirectUris);
    }

    public function testNativeClientsMayRegisterLoopbackHttp(): void
    {
        $result = $this->registrar->register([
            'application_type' => 'native',
            'redirect_uris' => ['http://127.0.0.1:1234/cb'],
            'token_endpoint_auth_method' => 'none',
        ]);

        $this->assertSame(['http://127.0.0.1:1234/cb'], $result['client']->redirectUris);
    }

    private function registrar(bool $allowPrivateSchemes): ClientRegistrar
    {
        return new ClientRegistrar(
            $this->storage,
            new TokenGenerator('test'),
            new FrozenClock(),
            Fixtures::resources(),
            $this->events,
            $allowPrivateSchemes,
        );
    }

    public static function fieldErrors(): array
    {
        return [
            'name' => [['name' => "A\nB"], InvalidClientException::FIELD_NAME, null],
            'scope' => [['name' => 'A', 'scopes' => ['admin']], InvalidClientException::FIELD_SCOPES, null],
            'too many uris' => [['name' => 'A', 'uris' => array_fill(0, 11, 'https://a.example/cb')], InvalidClientException::FIELD_REDIRECT_URIS, null],
            'one bad uri' => [['name' => 'A', 'uris' => ['https://a.example/cb', 'javascript:alert(1)']], InvalidClientException::FIELD_REDIRECT_URIS, 'javascript:alert(1)'],
            'introspection on public' => [['name' => 'A', 'confidential' => false, 'introspection' => true], InvalidClientException::FIELD_INTROSPECTION, null],
            'code grant without uri' => [['name' => 'A', 'uris' => []], InvalidClientException::FIELD_REDIRECT_URIS, null],
            'unknown grant type' => [['name' => 'A', 'grants' => ['password']], InvalidClientException::FIELD_GRANT_TYPES, null],
            'client credentials on public' => [['name' => 'A', 'confidential' => false, 'grants' => ['client_credentials']], InvalidClientException::FIELD_GRANT_TYPES, null],
            'uri that is not a string' => [['name' => 'A', 'uris' => [123]], InvalidClientException::FIELD_REDIRECT_URIS, null],
        ];
    }

    #[DataProvider('fieldErrors')]
    public function testCreateNamesTheFieldThatFailed(array $args, string $field, ?string $uri): void
    {
        try {
            $this->registrar->create(
                $args['name'],
                $args['uris'] ?? ['https://a.example/cb'],
                $args['confidential'] ?? true,
                $args['grants'] ?? ['authorization_code', 'refresh_token'],
                scopes: $args['scopes'] ?? null,
                allowIntrospection: $args['introspection'] ?? false,
            );
            $this->fail('Created.');
        } catch (InvalidClientException $e) {
            $this->assertSame($field, $e->field);
            $this->assertSame($uri, $e->redirectUri);
        }
        $this->assertSame([], $this->storage->findClients());
    }

    private function revokingRegistrar(): ClientRegistrar
    {
        $clock = new FrozenClock();

        return new ClientRegistrar(
            $this->storage,
            new TokenGenerator('test'),
            $clock,
            Fixtures::resources(),
            $this->events,
            false,
            new TokenRevoker($this->storage, $this->storage, $clock, $this->events),
        );
    }

    private function issueTokens(Client $client, int $families): void
    {
        $issuer = new TokenIssuer($this->storage, new TokenGenerator(), new FrozenClock(), $this->events, new Lifetimes());
        for ($i = 0; $i < $families; $i++) {
            $issuer->issue($client, '42', SubjectType::User, Fixtures::resources()->defaultResource(), [], 'family-' . $i, false);
        }
    }

    private function pendingCode(Client $client): AuthorizationCode
    {
        $code = new AuthorizationCode(
            id: Uuid::v4(),
            codeHash: TokenGenerator::hash(Uuid::v4()),
            clientInternalId: $client->id,
            subject: '42',
            redirectUri: 'https://app.example.com/cb',
            resource: Fixtures::MCP,
            scopes: ['content:read'],
            codeChallenge: str_repeat('a', 43),
            expiresAt: new DateTimeImmutable('+60 seconds'),
            createdAt: new DateTimeImmutable(),
        );
        $this->storage->saveCode($code);

        return $code;
    }

    public function testRevokeMarksTheClientAndEndsItsTokens(): void
    {
        $client = $this->registrar->create('Original', ['https://a.example/cb'], true)['client'];
        $this->issueTokens($client, 2);
        $code = $this->pendingCode($client);
        $this->events->events = [];

        $count = $this->revokingRegistrar()->revoke($client);

        $this->assertSame(2, $count);
        $stored = $this->storage->findClientById($client->id);
        $this->assertNotNull($stored?->revokedAt);
        $this->assertEquals((new FrozenClock())->now(), $stored->revokedAt);
        $this->assertNull($this->storage->findCodeByHash($code->codeHash));
        $this->assertCount(1, $this->events->ofType(TokenRevoked::class));
        $this->assertCount(1, $this->events->ofType(ClientRevoked::class));
        $this->assertSame(2, $this->events->ofType(ClientRevoked::class)[0]->tokens);
        $this->assertSame($client->id, $this->events->ofType(ClientRevoked::class)[0]->client->id);
        $this->assertTrue($this->events->ofType(ClientRevoked::class)[0]->client->isRevoked());
        $this->assertLessThan(
            array_search(ClientRevoked::class, array_map('get_class', $this->events->events), true),
            array_search(TokenRevoked::class, array_map('get_class', $this->events->events), true),
        );
    }

    public function testRevokeWorksForEveryKindOfClient(): void
    {
        foreach ([ClientType::Dynamic, ClientType::MetadataDocument] as $type) {
            $client = Fixtures::client(['type' => $type]);
            $this->storage->saveClient($client);

            $this->assertSame(0, $this->revokingRegistrar()->revoke($client));
            $this->assertTrue($this->storage->findClientById($client->id)?->isRevoked());
        }
    }

    public function testRevokingARevokedClientOnlyEndsTokensLeft(): void
    {
        $client = $this->registrar->create('Original', ['https://a.example/cb'], true)['client'];
        $this->issueTokens($client, 1);
        $registrar = $this->revokingRegistrar();
        $registrar->revoke($client);
        $first = $this->storage->findClientById($client->id)?->revokedAt;
        $this->issueTokens($client, 1);
        $this->events->events = [];

        $count = $registrar->revoke($client);

        $this->assertSame(1, $count);
        $this->assertCount(1, $this->events->ofType(TokenRevoked::class));
        $this->assertEquals($first, $this->storage->findClientById($client->id)?->revokedAt);
        $this->assertSame([], $this->events->ofType(ClientRevoked::class));
    }

    public function testRevokeOfAVanishedClientIsRefused(): void
    {
        $this->expectException(ClientNotEditableException::class);

        $this->revokingRegistrar()->revoke(Fixtures::client());
    }

    public function testRevokeWithoutARevokerIsALogicError(): void
    {
        $client = Fixtures::client();
        $this->storage->saveClient($client);

        $this->expectException(LogicException::class);

        $this->registrar->revoke($client);
    }

    public function testUpdateChangesOnlyTheManualSettings(): void
    {
        $created = $this->registrar->create('Original', ['https://a.example/cb'], true)['client'];

        $updated = $this->registrar->update(
            $created,
            ' Renamed ',
            ['https://a.example/cb', 'https://b.example/cb'],
            ['content:read'],
            true,
        );

        $stored = $this->storage->findClientById($created->id);
        foreach ([$updated, $stored] as $client) {
            $this->assertNotNull($client);
            $this->assertSame('Renamed', $client->name);
            $this->assertSame(['https://a.example/cb', 'https://b.example/cb'], $client->redirectUris);
            $this->assertSame(['content:read'], $client->scopes);
            $this->assertTrue($client->allowIntrospection);
            $this->assertSame($created->id, $client->id);
            $this->assertSame($created->clientId, $client->clientId);
            $this->assertSame($created->type, $client->type);
            $this->assertSame($created->applicationType, $client->applicationType);
            $this->assertSame($created->authMethod, $client->authMethod);
            $this->assertSame($created->grantTypes, $client->grantTypes);
            $this->assertSame($created->secretHash, $client->secretHash);
            $this->assertEquals($created->createdAt, $client->createdAt);
        }
    }

    public function testUpdateFollowsTheRulesOfCreate(): void
    {
        $created = $this->registrar->create('Original', ['https://a.example/cb'], true)['client'];

        try {
            $this->registrar->update($created, 'Original', ['not a uri'], null, false);
            $this->fail('Updated.');
        } catch (InvalidClientException $e) {
            $this->assertSame('redirectUris', $e->field);
        }
        $this->assertEquals($created, $this->storage->findClientById($created->id));
    }

    public function testUpdateKeepsPrivateSchemesForNativeClients(): void
    {
        $created = $this->registrar->create(
            'Desktop',
            ['myapp:/oauth'],
            false,
            applicationType: ApplicationType::Native,
        )['client'];

        $updated = $this->registrar->update($created, 'Desktop', ['myapp:/oauth', 'myapp:/other'], null, false);

        $this->assertSame(['myapp:/oauth', 'myapp:/other'], $updated->redirectUris);
    }

    public function testUpdateRefusesClientsThatAreNotManual(): void
    {
        $dynamic = $this->registrar->register(['redirect_uris' => ['https://a.example/cb']])['client'];
        $revoked = $this->registrar->create('Revoked', ['https://a.example/cb'], true)['client']
            ->withRevokedAt(new DateTimeImmutable('2026-01-02'));
        $this->storage->saveClient($revoked);

        foreach ([$dynamic, $revoked] as $client) {
            try {
                $this->registrar->update($client, 'Other', ['https://b.example/cb'], null, false);
                $this->fail('Updated.');
            } catch (ClientNotEditableException) {
                $this->assertEquals($client, $this->storage->findClientById($client->id));
            }
        }
        $this->assertSame([], $this->events->ofType(ClientUpdated::class));
    }

    public function testUpdateStartsFromTheStoredClient(): void
    {
        $stale = $this->registrar->create('Original', ['https://a.example/cb'], true)['client'];
        $this->storage->saveClient($stale->withRevokedAt(new DateTimeImmutable('2026-01-02')));

        $this->expectException(ClientNotEditableException::class);
        try {
            $this->registrar->update($stale, 'Other', ['https://b.example/cb'], null, false);
        } finally {
            $this->assertTrue($this->storage->findClientById($stale->id)?->isRevoked());
        }
    }

    public function testUpdateFromAStaleCopyKeepsTheNewSecret(): void
    {
        $stale = $this->registrar->create('Original', ['https://a.example/cb'], true)['client'];
        $regenerated = $this->registrar->regenerateSecret($stale);

        $updated = $this->registrar->update($stale, 'Renamed', ['https://a.example/cb'], null, false);

        $hash = TokenGenerator::hash($regenerated['secret']);
        $this->assertNotSame($stale->secretHash, $hash);
        $this->assertSame($hash, $updated->secretHash);
        $this->assertSame($hash, $this->storage->findClientById($stale->id)?->secretHash);
    }

    public function testUpdateUsesTheStoredApplicationType(): void
    {
        $web = $this->registrar->create('Web', ['https://a.example/cb'], true, applicationType: ApplicationType::Web)['client'];

        try {
            $this->registrar->update($web, 'Web', ['myapp:/cb'], null, false);
            $this->fail('Updated.');
        } catch (InvalidClientException $e) {
            $this->assertSame(InvalidClientException::FIELD_REDIRECT_URIS, $e->field);
        }
    }

    public function testUpdateUsesTheStoredConfidentiality(): void
    {
        $public = $this->registrar->create('Public', ['https://a.example/cb'], false)['client'];

        try {
            $this->registrar->update($public, 'Public', ['https://a.example/cb'], null, true);
            $this->fail('Updated.');
        } catch (InvalidClientException $e) {
            $this->assertSame(InvalidClientException::FIELD_INTROSPECTION, $e->field);
        }
    }

    public function testUpdateOfAVanishedClientFails(): void
    {
        $created = $this->registrar->create('Original', ['https://a.example/cb'], true)['client'];
        $other = new InMemoryStorage();
        $registrar = new ClientRegistrar(
            $other,
            new TokenGenerator('test'),
            new FrozenClock(),
            Fixtures::resources(),
            $this->events,
        );

        $this->expectException(ClientNotEditableException::class);
        $registrar->update($created, 'Other', ['https://b.example/cb'], null, false);
    }

    public function testUpdateDispatchesClientUpdated(): void
    {
        $created = $this->registrar->create('Original', ['https://a.example/cb'], true)['client'];

        $updated = $this->registrar->update($created, 'Renamed', ['https://a.example/cb'], null, false);

        $events = $this->events->ofType(ClientUpdated::class);
        $this->assertCount(1, $events);
        $this->assertEquals($updated, $events[0]->client);
        $this->assertEquals($created, $events[0]->previous);
    }

    public function testRegenerateSecretStoresANewHash(): void
    {
        $created = $this->registrar->create('Original', ['https://a.example/cb'], true);
        $client = $created['client'];

        $result = $this->registrar->regenerateSecret($client);

        $this->assertNotSame($created['secret'], $result['secret']);
        $this->assertSame(TokenGenerator::hash($result['secret']), $result['client']->secretHash);
        $this->assertEquals($client->withSecretHash(TokenGenerator::hash($result['secret'])), $result['client']);
        $this->assertEquals($result['client'], $this->storage->findClientById($client->id));
        $events = $this->events->ofType(ClientSecretRegenerated::class);
        $this->assertCount(1, $events);
        $this->assertSame(TokenGenerator::hash($result['secret']), $events[0]->client->secretHash);
    }

    public function testRegenerateSecretRefusesPublicNonManualAndRevokedClients(): void
    {
        $public = $this->registrar->create('Public', ['https://a.example/cb'], false)['client'];
        $dynamic = $this->registrar->register([
            'redirect_uris' => ['https://a.example/cb'],
            'token_endpoint_auth_method' => 'client_secret_basic',
        ])['client'];
        $revoked = $this->registrar->create('Revoked', ['https://a.example/cb'], true)['client']
            ->withRevokedAt(new DateTimeImmutable('2026-01-02'));
        $this->storage->saveClient($revoked);

        foreach ([$public, $dynamic, $revoked] as $client) {
            try {
                $this->registrar->regenerateSecret($client);
                $this->fail('Regenerated.');
            } catch (ClientNotEditableException) {
                $this->assertEquals($client, $this->storage->findClientById($client->id));
            }
        }
        $this->assertSame([], $this->events->ofType(ClientSecretRegenerated::class));
    }

    public function testRegenerateSecretStartsFromTheStoredClient(): void
    {
        $stale = $this->registrar->create('Original', ['https://a.example/cb'], true)['client'];
        $this->registrar->update($stale, 'Renamed', ['https://a.example/cb'], null, false);

        $result = $this->registrar->regenerateSecret($stale);

        $this->assertSame('Renamed', $result['client']->name);
        $this->assertSame('Renamed', $this->storage->findClientById($stale->id)?->name);
        $this->assertSame(TokenGenerator::hash($result['secret']), $this->storage->findClientById($stale->id)?->secretHash);
    }

    public function testRegenerateSecretDoesNotUndoARevocation(): void
    {
        $stale = $this->registrar->create('Original', ['https://a.example/cb'], true)['client'];
        $this->storage->saveClient($stale->withRevokedAt(new DateTimeImmutable('2026-01-02')));

        try {
            $this->registrar->regenerateSecret($stale);
            $this->fail('Regenerated.');
        } catch (ClientNotEditableException) {
            $stored = $this->storage->findClientById($stale->id);
            $this->assertTrue($stored?->isRevoked());
            $this->assertSame($stale->secretHash, $stored->secretHash);
        }
        $this->assertSame([], $this->events->ofType(ClientSecretRegenerated::class));
    }

    public function testRegenerateSecretOfAVanishedClientFails(): void
    {
        $created = $this->registrar->create('Original', ['https://a.example/cb'], true)['client'];
        $registrar = new ClientRegistrar(
            new InMemoryStorage(),
            new TokenGenerator('test'),
            new FrozenClock(),
            Fixtures::resources(),
            $this->events,
        );

        $this->expectException(ClientNotEditableException::class);
        $registrar->regenerateSecret($created);
    }
}
