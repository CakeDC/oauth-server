<?php
declare(strict_types=1);

namespace CakeDC\OAuth\Server\Test\TestCase\Storage\Pdo;

use CakeDC\OAuth\Server\Client\ClientType;
use CakeDC\OAuth\Server\Grant\Consent;
use CakeDC\OAuth\Server\Storage\Pdo\PdoStorage;
use CakeDC\OAuth\Server\Support\Uuid;
use CakeDC\OAuth\Server\Test\Support\HookedPdo;
use CakeDC\OAuth\Server\Token\TokenType;
use PDO;
use PDOException;

/**
 * Races a sequential contract cannot show: another request commits between the storage's read and its
 * write. Used by the PDO contract tests of every driver, which provide connect().
 */
trait PdoConcurrencyTestsTrait
{
    /**
     * A connection to empty tables with the default prefix.
     */
    abstract protected function connect(): HookedPdo;

    /**
     * Two first consents for the same person, client and resource (a double click on "Allow"): the one
     * that loses the race on the unique key updates the winner's row instead of failing.
     */
    public function testAConcurrentFirstConsentUpdatesInsteadOfFailing(): void
    {
        $pdo = $this->connect();
        $storage = new PdoStorage($pdo);
        $client = $this->makeClient();
        $storage->saveClient($client);
        $resource = 'https://example.com/mcp';
        $winner = new Consent(
            Uuid::v4(),
            '42',
            $client->id,
            $resource,
            ['content:read'],
            $this->instant(),
            $this->instant(),
        );
        $pdo->beforePrepare(
            'INSERT INTO oauth_consents',
            fn(PDO $pdo) => (new PdoStorage($pdo))->saveConsent($winner),
        );

        $storage->saveConsent(
            new Consent(
                Uuid::v4(),
                '42',
                $client->id,
                $resource,
                ['content:write'],
                $this->instant(5),
                $this->instant(5),
            ),
        );

        $found = $storage->findConsent('42', $client->id, $resource);
        $this->assertNotNull($found);
        $this->assertSame($winner->id, $found->id);
        $this->assertSame(['content:write'], $found->scopes);
        $this->assertEquals($this->instant(), $found->createdAt);
        $this->assertEquals($this->instant(5), $found->modifiedAt);
        $this->assertCount(1, $storage->findConsentsBySubject('42'));
    }

    /**
     * A client selected for pruning and then used by a request (its last use recorded) is kept.
     */
    public function testPruneKeepsAClientTouchedAfterItWasSelected(): void
    {
        $day = 86400;
        $pdo = $this->connect();
        $storage = new PdoStorage($pdo);
        $used = $this->makeClient(ClientType::Dynamic);
        $unused = $this->makeClient(ClientType::MetadataDocument, 'https://old.example/client.json');
        $storage->saveClient($used);
        $storage->saveClient($unused);
        $code = $this->makeCode($used, 20 * $day);
        $storage->saveCode($code);
        $storage->saveConsent(
            new Consent(
                Uuid::v4(),
                '42',
                $used->id,
                'https://example.com/mcp',
                ['a'],
                $this->instant(),
                $this->instant(),
            ),
        );
        $pdo->beforeTransaction(
            fn(PDO $pdo) => (new PdoStorage($pdo))->touchClient($used->id, $this->instant(10 * $day)),
        );

        $result = $storage->prune($this->instant(10 * $day), 2 * $day, $day);

        $this->assertSame(1, $result->clients);
        $this->assertSame(0, $result->codes);
        $this->assertNotNull($storage->findClientById($used->id));
        $this->assertNotNull($storage->findCodeByHash($code->codeHash));
        $this->assertNotNull($storage->findConsent('42', $used->id, 'https://example.com/mcp'));
        $this->assertNull($storage->findClientById($unused->id));
    }

    /**
     * A client selected for pruning that gets a live token before its rows are deleted is kept, with
     * the token.
     */
    public function testPruneKeepsAClientThatGotALiveTokenAfterItWasSelected(): void
    {
        $day = 86400;
        $pdo = $this->connect();
        $storage = new PdoStorage($pdo);
        $client = $this->makeClient(ClientType::Dynamic);
        $storage->saveClient($client);
        $old = $this->makeToken($client, expiresIn: 60);
        $storage->saveToken($old);
        $fresh = $this->makeToken($client, TokenType::Refresh, expiresIn: 30 * $day, createdAt: 10 * $day);
        $pdo->beforeTransaction(fn(PDO $pdo) => (new PdoStorage($pdo))->saveToken($fresh));

        $result = $storage->prune($this->instant(10 * $day), 2 * $day, $day);

        $this->assertSame(0, $result->clients);
        $this->assertSame(1, $result->tokens);
        $this->assertNotNull($storage->findClientById($client->id));
        $this->assertNotNull($storage->findTokenById($fresh->id));
        $this->assertNull($storage->findTokenById($old->id));
    }

    public function testARevocationThatLosesADeadlockIsTriedAgain(): void
    {
        $pdo = $this->connect();
        $storage = new PdoStorage($pdo);
        $client = $this->makeClient();
        $storage->saveClient($client);
        $token = $this->makeToken($client);
        $storage->saveToken($token);
        $pdo->beforePrepare('UPDATE oauth_tokens SET revoked_at', static function (): void {
            $deadlock = new PDOException('Deadlock found when trying to get lock; try restarting transaction');
            $deadlock->errorInfo = ['40001', 1213, 'Deadlock found when trying to get lock'];

            throw $deadlock;
        });

        $this->assertSame(1, $storage->revokeTokenFamily($token->familyId, $this->instant(5)));
        $this->assertNotNull($storage->findTokenById($token->id)?->revokedAt);
    }

    public function testDeletingPendingCodesThatLosesADeadlockIsTriedAgain(): void
    {
        $pdo = $this->connect();
        $storage = new PdoStorage($pdo);
        $client = $this->makeClient();
        $storage->saveClient($client);
        $storage->saveCode($this->makeCode($client));
        $storage->saveCode($this->makeCode($client, subject: '7'));
        foreach (['subject' => '42', 'client' => $client->id] as $by => $value) {
            $pdo->beforePrepare('DELETE FROM oauth_authorization_codes', static function (): void {
                $deadlock = new PDOException('Deadlock found when trying to get lock; try restarting transaction');
                $deadlock->errorInfo = ['40001', 1213, 'Deadlock found when trying to get lock'];

                throw $deadlock;
            });

            $deleted = $by === 'subject' ? $storage->deleteCodesBySubject($value) : $storage->deleteCodesByClient($value);

            $this->assertSame(1, $deleted, $by);
        }
    }

    /**
     * Inside a transaction of the caller a deadlock ends the whole transaction, so trying the statement again would
     * run it alone: the error goes to the caller, who decides.
     */
    public function testADeadlockInsideTheCallersTransactionIsNotTriedAgain(): void
    {
        $pdo = $this->connect();
        $storage = new PdoStorage($pdo);
        $client = $this->makeClient();
        $storage->saveClient($client);
        $storage->saveCode($this->makeCode($client));
        $token = $this->makeToken($client);
        $storage->saveToken($token);
        $calls = [
            'UPDATE oauth_tokens' => fn() => $storage->revokeTokenFamily($token->familyId, $this->instant(10)),
            'DELETE FROM oauth_authorization_codes' => fn() => $storage->deleteCodesBySubject('42'),
        ];
        foreach ($calls as $prefix => $call) {
            $hooks = 0;
            $pdo->beforePrepare($prefix, static function () use (&$hooks): void {
                $hooks++;
                $deadlock = new PDOException('Deadlock found when trying to get lock; try restarting transaction');
                $deadlock->errorInfo = ['40001', 1213, 'Deadlock found when trying to get lock'];

                throw $deadlock;
            });
            $pdo->beginTransaction();
            try {
                $call();
                $this->fail($prefix . ' was tried again inside the transaction.');
            } catch (PDOException $e) {
                $this->assertSame('40001', $e->errorInfo[0] ?? null, $prefix);
            } finally {
                $pdo->rollBack();
            }
            $this->assertSame(1, $hooks, $prefix);
        }
    }
}
