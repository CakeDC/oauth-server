<?php
declare(strict_types=1);

namespace CakeDC\OAuth\Server\Test\TestCase\Client;

use CakeDC\OAuth\Server\Event\ClientSecretRegenerated;
use CakeDC\OAuth\Server\Exception\OAuthException;
use CakeDC\OAuth\Server\Test\Support\ServerHarness;
use PHPUnit\Framework\TestCase;

class ClientSecretRegenerationTest extends TestCase
{
    public function testTheOldSecretStopsWorkingAtOnce(): void
    {
        $harness = new ServerHarness();
        $registrar = $harness->server->clientRegistrar();
        $created = $registrar->create('Admin', ['https://app.example.com/cb'], true);
        $client = $created['client'];
        $old = (string)$created['secret'];

        $result = $registrar->regenerateSecret($client);

        $authenticator = $harness->server->clientAuthenticator();
        $uri = 'https://example.com/oauth/token';
        $basic = fn(string $secret): array => [
            'Authorization' => 'Basic ' . base64_encode($client->clientId . ':' . $secret),
        ];
        try {
            $authenticator->authenticate($harness->form($uri, [], $basic($old)), []);
            $this->fail('The old secret still works.');
        } catch (OAuthException $e) {
            $this->assertSame('invalid_client', $e->error);
        }
        $authenticated = $authenticator->authenticate($harness->form($uri, [], $basic($result['secret'])), []);
        $this->assertSame($client->id, $authenticated->id);
    }

    public function testTheSecretIsNotInTheEvent(): void
    {
        $harness = new ServerHarness();
        $registrar = $harness->server->clientRegistrar();
        $client = $registrar->create('Admin', ['https://app.example.com/cb'], true)['client'];

        $result = $registrar->regenerateSecret($client);

        $events = $harness->events->ofType(ClientSecretRegenerated::class);
        $this->assertCount(1, $events);
        $this->assertStringNotContainsString($result['secret'], var_export($events[0], true));
    }
}
