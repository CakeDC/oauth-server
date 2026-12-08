<?php
declare(strict_types=1);

namespace CakeDC\OAuth\Server\Test\TestCase\Storage\Pdo;

use CakeDC\OAuth\Server\Grant\AuthorizationCode;
use CakeDC\OAuth\Server\Storage\Pdo\PdoStorage;
use CakeDC\OAuth\Server\Support\Uuid;
use CakeDC\OAuth\Server\Test\Support\Fixtures;
use CakeDC\OAuth\Server\Token\TokenGenerator;
use DateTimeImmutable;
use DateTimeZone;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Sixteen processes exchange the same authorization code at the same moment, in a table that already holds the
 * revoked tokens of a server that has been running. One gets the tokens and the others revoke them all: no exchange
 * fails and no token is left alive. On MySQL the revocations of different families used to deadlock through the
 * `revoked_at` index. Runs on SQLite always, and on PostgreSQL and MySQL or MariaDB when OAUTH_TEST_PGSQL_DSN or
 * OAUTH_TEST_MYSQL_DSN is set. Needs proc_open().
 */
class ConcurrentCodeExchangeTest extends TestCase
{
    private const WORKERS = 16;

    private const ROUNDS = 8;

    private const OLD_REVOKED_TOKENS = 2000;

    private ?string $sqliteFile = null;

    protected function tearDown(): void
    {
        if ($this->sqliteFile !== null && is_file($this->sqliteFile)) {
            unlink($this->sqliteFile);
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function engines(): array
    {
        return ['SQLite' => ['SQLITE'], 'PostgreSQL' => ['PGSQL'], 'MySQL or MariaDB' => ['MYSQL']];
    }

    #[DataProvider('engines')]
    public function testSimultaneousExchangesOfOneCodeRevokeEverythingWithoutAnError(string $engine): void
    {
        if (!function_exists('proc_open')) {
            $this->markTestSkipped('proc_open() is disabled.');
        }
        [$dsn, $user, $password] = $this->connection($engine);
        $pdo = new PDO($dsn, $user, $password, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        PdoStorage::createTables($pdo);
        foreach (['oauth_consents', 'oauth_tokens', 'oauth_authorization_codes', 'oauth_clients'] as $table) {
            $pdo->exec('DELETE FROM ' . $table);
        }
        $storage = new PdoStorage($pdo);
        $client = Fixtures::client();
        $storage->saveClient($client);
        $this->insertOldRevokedTokens($pdo, $client->id);

        $answers = [];
        for ($round = 0; $round < self::ROUNDS; $round++) {
            $code = new AuthorizationCode(
                id: Uuid::v4(),
                codeHash: TokenGenerator::hash(Uuid::v4()),
                clientInternalId: $client->id,
                subject: '42',
                redirectUri: 'https://app.example.com/cb',
                resource: Fixtures::MCP,
                scopes: ['content:read'],
                codeChallenge: str_repeat('a', 43),
                expiresAt: new DateTimeImmutable('+1 hour', new DateTimeZone('UTC')),
                createdAt: new DateTimeImmutable('now', new DateTimeZone('UTC')),
            );
            $storage->saveCode($code);
            $start = sprintf('%.6F', microtime(true) + 0.5);
            $workers = [];
            for ($i = 0; $i < self::WORKERS; $i++) {
                $workers[] = $this->start($dsn, $user, $password, [$client->id, $code->id, $code->codeHash, $start]);
            }
            foreach ($workers as $worker) {
                $answers[] = $this->finish($worker);
            }
        }

        $errors = array_values(array_diff($answers, ['won', 'lost']));
        $this->assertSame(
            [],
            array_slice($errors, 0, 3),
            sprintf('%d of %d exchanges failed.', count($errors), count($answers)),
        );
        $this->assertCount(self::ROUNDS, array_keys($answers, 'won', true), 'One exchange wins each code.');
        $this->assertSame(
            0,
            (int)$pdo->query('SELECT COUNT(*) FROM oauth_tokens WHERE revoked_at IS NULL')?->fetchColumn(),
            'A reused code leaves no token alive.',
        );
    }

    /**
     * Revoked tokens of other families, as a server that has run a while has.
     */
    private function insertOldRevokedTokens(PDO $pdo, string $clientId): void
    {
        $then = (new DateTimeImmutable('-1 day', new DateTimeZone('UTC')))->format('Y-m-d H:i:s');
        $insert = $pdo->prepare(
            'INSERT INTO oauth_tokens (id, token_hash, type, family_id, oauth_client_id, subject, subject_type, '
            . "resource, scopes, revoked_at, created, modified) VALUES (?, ?, 'access', ?, ?, '42', 'user', ?, "
            . "'[]', ?, ?, ?)",
        );
        $pdo->beginTransaction();
        for ($i = 0; $i < self::OLD_REVOKED_TOKENS; $i++) {
            $insert->execute([
                Uuid::v4(),
                TokenGenerator::hash(Uuid::v4()),
                Uuid::v4(),
                $clientId,
                Fixtures::MCP,
                $then,
                $then,
                $then,
            ]);
        }
        $pdo->commit();
    }

    /**
     * @return array{string, string, string}
     */
    private function connection(string $engine): array
    {
        if ($engine === 'SQLITE') {
            $this->sqliteFile = (string)tempnam(sys_get_temp_dir(), 'oauth-exchange-');

            return ['sqlite:' . $this->sqliteFile, '', ''];
        }
        $dsn = getenv('OAUTH_TEST_' . $engine . '_DSN');
        if (!is_string($dsn) || $dsn === '') {
            $this->markTestSkipped('OAUTH_TEST_' . $engine . '_DSN is not set.');
        }

        return [
            $dsn,
            (string)getenv('OAUTH_TEST_' . $engine . '_USER'),
            (string)getenv('OAUTH_TEST_' . $engine . '_PASSWORD'),
        ];
    }

    /**
     * @param list<string> $arguments
     * @return array{process: resource, pipes: array<int, resource>}
     */
    private function start(string $dsn, string $user, string $password, array $arguments): array
    {
        $env = ['OAUTH_EXCHANGE_DSN' => $dsn, 'OAUTH_EXCHANGE_USER' => $user, 'OAUTH_EXCHANGE_PASSWORD' => $password];
        $process = proc_open(
            [PHP_BINARY, dirname(__DIR__, 3) . '/Support/code-exchange-worker.php', ...$arguments],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            null,
            $env + getenv(),
        );
        $this->assertIsResource($process);

        return ['process' => $process, 'pipes' => $pipes];
    }

    /**
     * @param array{process: resource, pipes: array<int, resource>} $worker
     */
    private function finish(array $worker): string
    {
        $output = trim((string)stream_get_contents($worker['pipes'][1]) . (string)stream_get_contents($worker['pipes'][2]));
        fclose($worker['pipes'][1]);
        fclose($worker['pipes'][2]);
        proc_close($worker['process']);

        return $output;
    }
}
