<?php
declare(strict_types=1);

namespace CakeDC\OAuth\Server\Test\TestCase\Storage\Pdo;

use CakeDC\OAuth\Server\Storage\Pdo\PdoStorage;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The files of schema/upgrades turn a database of the previous release into what the schema files create today.
 * Runs on SQLite always, and on PostgreSQL and MySQL or MariaDB when OAUTH_TEST_PGSQL_DSN or OAUTH_TEST_MYSQL_DSN
 * is set.
 */
class SchemaUpgradeTest extends TestCase
{
    /**
     * @return array<string, array{string}>
     */
    public static function engines(): array
    {
        return ['SQLite' => ['SQLITE'], 'PostgreSQL' => ['PGSQL'], 'MySQL or MariaDB' => ['MYSQL']];
    }

    #[DataProvider('engines')]
    public function testTheUpgradeOf110ReplacesTheFamilyIndex(string $engine): void
    {
        $pdo = $this->connect($engine);
        $driver = (string)$pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
        PdoStorage::createTables($pdo);
        // The index of 1.0.x in place of today's, whatever an earlier run of this test left in a shared database.
        $indexes = $this->indexes($pdo, $driver);
        if ($driver === 'mysql') {
            if (isset($indexes['oauth_tokens_family_id_revoked_at'])) {
                $pdo->exec('ALTER TABLE oauth_tokens DROP INDEX oauth_tokens_family_id_revoked_at');
            }
            if (!isset($indexes['oauth_tokens_family_id'])) {
                $pdo->exec('ALTER TABLE oauth_tokens ADD INDEX oauth_tokens_family_id (family_id)');
            }
        } else {
            $pdo->exec('DROP INDEX IF EXISTS oauth_tokens_family_id_revoked_at');
            $pdo->exec('CREATE INDEX IF NOT EXISTS oauth_tokens_family_id ON oauth_tokens (family_id)');
        }

        $file = dirname(__DIR__, 4) . '/schema/upgrades/1.1.0-' . $driver . '.sql';
        foreach (array_filter(array_map('trim', explode(';', $this->withoutComments($file)))) as $statement) {
            $pdo->exec($statement);
        }

        $indexes = $this->indexes($pdo, $driver);
        $this->assertArrayNotHasKey('oauth_tokens_family_id', $indexes);
        $this->assertSame(['family_id', 'revoked_at'], $indexes['oauth_tokens_family_id_revoked_at'] ?? null);
    }

    private function withoutComments(string $file): string
    {
        return (string)preg_replace('/^--.*$/m', '', (string)file_get_contents($file));
    }

    /**
     * @return array<string, list<string>> The indexes of oauth_tokens and their columns, in order.
     */
    private function indexes(PDO $pdo, string $driver): array
    {
        $indexes = [];
        if ($driver === 'sqlite') {
            foreach ($pdo->query('PRAGMA index_list(oauth_tokens)')?->fetchAll(PDO::FETCH_ASSOC) ?: [] as $index) {
                $columns = $pdo->query("PRAGMA index_info('" . $index['name'] . "')")?->fetchAll(PDO::FETCH_ASSOC) ?: [];
                $indexes[(string)$index['name']] = array_map(fn(array $c): string => (string)$c['name'], $columns);
            }

            return $indexes;
        }
        $sql = $driver === 'mysql'
            ? 'SELECT INDEX_NAME AS i, COLUMN_NAME AS c FROM information_schema.STATISTICS '
                . "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'oauth_tokens' ORDER BY INDEX_NAME, SEQ_IN_INDEX"
            : 'SELECT i.relname AS i, a.attname AS c FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid '
                . 'JOIN pg_class t ON t.oid = x.indrelid JOIN pg_attribute a ON a.attrelid = t.oid '
                . "AND a.attnum = ANY(x.indkey) WHERE t.relname = 'oauth_tokens' "
                . 'ORDER BY i.relname, array_position(x.indkey::int2[], a.attnum)';
        foreach ($pdo->query($sql)?->fetchAll(PDO::FETCH_ASSOC) ?: [] as $row) {
            $indexes[(string)$row['i']][] = (string)$row['c'];
        }

        return $indexes;
    }

    private function connect(string $engine): PDO
    {
        if ($engine === 'SQLITE') {
            return new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        }
        $dsn = getenv('OAUTH_TEST_' . $engine . '_DSN');
        if (!is_string($dsn) || $dsn === '') {
            $this->markTestSkipped('OAUTH_TEST_' . $engine . '_DSN is not set.');
        }
        // The upgrade ends where the schema files of today start, so the other tests of the run find what they expect.
        return new PDO(
            $dsn,
            (string)getenv('OAUTH_TEST_' . $engine . '_USER'),
            (string)getenv('OAUTH_TEST_' . $engine . '_PASSWORD'),
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION],
        );
    }
}
