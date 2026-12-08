# Storage

The server keeps clients, authorization codes, tokens and consents in a storage you choose.

## `StorageInterface`

`StorageInterface` is the union of five smaller interfaces. A class may implement all of them, as
`PdoStorage` and `InMemoryStorage` do.

| Interface | Stores | Methods |
| --- | --- | --- |
| `ClientRepositoryInterface` | Clients | `findClientByClientId`, `findClientById`, `saveClient`, `touchClient`, `findClients` |
| `AuthorizationCodeRepositoryInterface` | Codes | `saveCode`, `findCodeByHash`, `consumeCode`, `deleteCodesBySubject`, `deleteCodesByClient` |
| `TokenRepositoryInterface` | Access, refresh and personal tokens | `saveToken`, `findTokenByHash`, `findTokenById`, `markTokenUsed`, `revokeToken`, `revokeTokenFamily`, `revokeTokensBySubject`, `revokeTokensByClient`, `findTokensByFamily`, `findActiveTokensBySubject`, `touchToken` |
| `ConsentRepositoryInterface` | Consents | `findConsent`, `saveConsent`, `deleteConsent`, `findConsentsBySubject`, `deleteConsentsBySubject` |
| `MaintenanceInterface` | Housekeeping | `prune` |

Tokens, codes and client secrets are only ever stored as SHA-256 hashes. The raw value exists only
in the response that creates it.

## `PdoStorage`

```php
use CakeDC\OAuth\Server\Storage\Pdo\PdoStorage;

$pdo = new PDO('mysql:host=127.0.0.1;dbname=app;charset=utf8mb4', $user, $password);
PdoStorage::createTables($pdo);            // once, or from a migration
$storage = new PdoStorage($pdo);           // prefix 'oauth_'
```

- `new PdoStorage(PDO $pdo, string $tablePrefix = 'oauth_')`. The prefix may contain lowercase letters,
  digits and `_`. The storage switches the connection to `PDO::ERRMODE_EXCEPTION`.
- `PdoStorage::createTables(PDO $pdo, string $tablePrefix = 'oauth_')` runs the schema file that
  matches the driver (`sqlite`, `mysql` or `pgsql`). It throws `RuntimeException` for another driver.
  With a custom prefix, table, index and constraint names get the prefix, and the column
  `oauth_client_id` keeps its name.
- On MySQL use a DSN with `charset=utf8mb4`. Consider `PDO::ATTR_EMULATE_PREPARES => false`.
- SQLite must be 3.24 or newer, because `saveConsent()` is an upsert (`ON CONFLICT`). The test suite
  runs on MySQL 8.4, MariaDB 11.8 and PostgreSQL 17.
- On SQLite the `REFERENCES` clauses are only enforced with `PRAGMA foreign_keys = ON`. Pruning deletes
  child rows explicitly, so it works either way.
- Dates are stored in UTC.

## `InMemoryStorage`

```php
use CakeDC\OAuth\Server\Storage\InMemory\InMemoryStorage;

$storage = new InMemoryStorage();
```

Everything lives in PHP arrays and disappears at the end of the request. Use it in tests. It is not
safe for production: nothing is shared between processes.

The testing helpers `CakeDC\OAuth\Server\Testing\ArrayCache` (a PSR-16 cache for rate limiting) and
`FrozenClock` (a PSR-20 clock you can move) are meant for tests too.

## Writing your own storage

Implement `StorageInterface` (for example on Doctrine, Eloquent or a document database). Then prove
it works by running the contract test against it. `StorageContractTestCase` ships in the package
(`CakeDC\OAuth\Server\Testing`) and needs PHPUnit in your dev dependencies.

```php
<?php
declare(strict_types=1);

namespace App\Test\TestCase;

use App\OAuth\DoctrineStorage;
use CakeDC\OAuth\Server\Storage\StorageInterface;
use CakeDC\OAuth\Server\Testing\StorageContractTestCase;

class DoctrineStorageTest extends StorageContractTestCase
{
    protected function createStorage(): StorageInterface
    {
        $storage = new DoctrineStorage(/* a test connection */);
        $storage->truncateEverything(); // the contract needs an empty storage each time

        return $storage;
    }
}
```

Run it with `vendor/bin/phpunit`. The contract pins the behaviour below. If a test fails, the
storage would have a security bug in production.

### Atomic operations and why they matter

| Operation | Rule | Why |
| --- | --- | --- |
| `consumeCode($id, $at, $familyId)` | Marks the code used and records the family, in one step. Of two concurrent calls only one returns `true` | A code must work once, even when two requests race |
| `markTokenUsed($id, $at)` | Marks a refresh token used in one step; `true` for one caller only. A revoked token is never marked (`false`). Clears the token's `rotationSeal` | Refresh rotation must have one winner, and a revocation beats a rotation in flight |
| `revokeToken`, `revokeTokenFamily`, `revokeTokensBySubject`, `revokeTokensByClient` | Only change rows that are not revoked yet, and return how many they changed | Counts in events must be exact, and the first revocation time must not be overwritten |
| `deleteCodesBySubject($subject, $clientInternalId = null)`, `deleteCodesByClient($clientInternalId)` | Delete the codes that were not used yet (expired or not) of a subject, optionally only of one client, or of a client, in one statement, and return how many. Used codes stay. The subject compares exactly | Revoking a person, a connection or a client must also stop the codes issued just before. A code consumed at that moment is either deleted first (so `consumeCode()` fails) or kept as used |
| `saveCode`, `saveToken` | Insert only. A code or token whose id already exists makes the call throw a `RuntimeException` (a `PDOException` is one) and leaves the stored row unchanged | A stored token must never be overwritten by another one with the same id |
| `saveClient` | Inserts or updates by internal id. Never clears a stored `revokedAt`. A `client_id` that belongs to another row (another internal id) makes the call throw a `RuntimeException` and leaves both rows unchanged, as a unique key does | Revocation is permanent. A stale copy of a client must not undo it, and two rows for one `client_id` would let a revocation hold on one and miss the other. Two concurrent first fetches of a metadata document rely on the second insert failing |
| `saveConsent` | Inserts, or replaces the scopes of the consent with the same subject, client and resource, keeping its id and creation time. Two first saves that race (a double click on "Allow") must not fail: the second replaces the scopes of the first | One consent per subject, client and resource |
| `findConsentsBySubject`, `deleteConsentsBySubject` | List (oldest first) and delete every consent of one subject, comparing the subject exactly (`Alice` is not `alice`). The delete returns how many it removed | Removing a person completely, for example when an account is deleted |
| `prune` | Deletes in the way described in [operations](operations.md) and returns a `PruneResult` that counts cascaded rows too. A client is deleted only if it is still unused at that moment (checked in the same statement that claims it), not merely when it was selected | Housekeeping must not leave orphans, nor delete a client that a request just used |

### What the contract cannot prove

The contract runs one call after another, so it cannot see a race. A storage that reads a row, checks it
in PHP and writes it back (for example an ORM that loads an entity, changes it and saves it) passes every
test and still fails in production, where two requests interleave between the read and the write. Each
rule above that says "in one step", "only one returns `true`" or "must not fail" needs a single atomic
statement in your database:

- a conditional `UPDATE` whose `WHERE` repeats the condition, and whose affected row count is the
  answer: `UPDATE ... SET used_at = ? WHERE id = ? AND used_at IS NULL` for `consumeCode()`, the same
  plus `AND revoked_at IS NULL` for `markTokenUsed()`, `WHERE revoked_at IS NULL AND ...` for the
  revocations;
- a conditional `DELETE` for `deleteCodesBySubject()` and `deleteCodesByClient()`
  (`... WHERE subject = ? AND used_at IS NULL`);
- a unique key on the `client_id` (or a hash of it), so that `saveClient()` with another row's
  `client_id` fails in the database, not after a lookup;
- an upsert (`INSERT ... ON CONFLICT DO UPDATE`, `INSERT ... ON DUPLICATE KEY UPDATE`), or an insert that
  falls back to an update when it hits the unique key, for `saveConsent()`;
- for `prune()`, a check that is repeated in the statement that deletes or claims the client, not only
  in the query that selected it.

`PdoStorage` does all of this. Its own tests replay the races in two ways:

- In one process, a hooked connection commits the other request's write just before a statement is
  prepared or a transaction begins (a first consent saved concurrently, a client used or given a live
  token after `prune()` selected it). These run on SQLite, MySQL, MariaDB and PostgreSQL. They cannot
  hold a lock open, so they do not prove that a statement waits for a write still in flight.
- `PruneLockTest` runs `prune()` in a second process while the test holds a token insert for the
  candidate client in an open transaction, and checks that the client and the new token survive. It
  runs on PostgreSQL and on MySQL or MariaDB when their DSN variables are set (as in CI). On PostgreSQL
  it pins the `SELECT ... FOR UPDATE` that `prune()` takes on the client row: the claiming `UPDATE`
  alone does not wait for the insert there (it changes no key column, and the insert holds only a
  key-share lock), so without the row lock the client is deleted and the new token cascaded away. On
  MySQL and MariaDB the claiming `UPDATE` already waits for the insert's lock, so the test passes either
  way and the row lock is a second line there.

The other rules (`consumeCode()`, `markTokenUsed()`, the revocations, the code deletes, the unique
`client_id`) rest on the single conditional statements and unique keys above. The contract checks their
results one call at a time, and the endpoint tests replay the races on top of `InMemoryStorage`. Two
tests also run them in separate processes against the database: `ConcurrentRefreshTest` (sixteen
refreshes with one token) and `ConcurrentCodeExchangeTest` (sixteen exchanges of one code, which revoke
each other's tokens).

With an ORM, use its query builder for these statements (`updateAll()`, `deleteAll()` or the
equivalent) and check the returned count, rather than loading and saving entities.

### Deadlocks

Concurrent revocations can deadlock on MySQL, MariaDB and PostgreSQL (several replays of one
authorization code each revoke two token families), and the database then aborts one of them. A lost
revocation leaves tokens alive. `PdoStorage` runs each revocation, and each deletion of pending codes
that comes before revoking a person or a client, through `CakeDC\OAuth\Server\Support\Deadlock::retry()`.
It tries the statement up to three times when it fails with SQLSTATE `40001` or `40P01`, and not at all
inside a transaction of the caller: the deadlock rolled the whole transaction back, so the error goes
to whoever opened it. It finds the `PDOException` behind your library's own exception through
`getPrevious()`. A storage of your own can do the same:

```php
use CakeDC\OAuth\Server\Support\Deadlock;

public function revokeTokenFamily(string $familyId, DateTimeImmutable $at): int
{
    return Deadlock::retry(
        fn(): int => $this->connection->executeStatement(
            'UPDATE oauth_tokens SET revoked_at = ?, modified = ? WHERE family_id = ? AND revoked_at IS NULL',
            [$at->format('Y-m-d H:i:s'), $at->format('Y-m-d H:i:s'), $familyId],
        ),
        $this->connection->isTransactionActive(),
    );
}
```

Index the tokens as the schema files do, too. The family index includes `revoked_at`: without it,
revocations of different families deadlock on MySQL often enough that three tries are not enough.

Other rules the contract pins:

- Malformed or unknown ids return `null`, `false`, `0` or `[]`. They never throw.
- Subjects compare case-sensitively (`'Ada'` and `'ada'` are two people). MySQL tables use
  `utf8mb4_bin` for this.
- Client ids can be long URLs, up to 2048 characters. `PdoStorage` looks clients up through
  `client_id_hash`, a SHA-256 of the `client_id`.
- Tokens keep `family_started_at`, the time the family began. The family lifetime depends on it and it
  must survive rows being pruned.
- A refresh token issued by a rotation keeps `rotation_seal` (`Token::$rotationSeal`), opaque text that
  storage saves and returns as it is, until the token is marked used. Concurrent refreshes and retries
  get the same pair through it ([security](security.md#concurrent-refreshes)).
- `findTokensByFamily` and `findActiveTokensBySubject` return the oldest first.

## Schema reference

All text columns that hold lists (`redirect_uris`, `grant_types`, `scopes`, `metadata`) store JSON.
Column types below are from the MySQL file. SQLite and PostgreSQL use their closest types
(PostgreSQL ids are `CHAR(36)` and times are `TIMESTAMP(0)`).

### `oauth_clients`

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `CHAR(36)` primary key | Internal UUID. Foreign keys point here |
| `client_id` | `TEXT` | The public `client_id`. A URL for metadata document clients |
| `client_id_hash` | `CHAR(64)` unique | SHA-256 of `client_id`, used for lookups |
| `type` | `VARCHAR(20)` | `registered`, `dynamic` or `metadata_document` |
| `application_type` | `VARCHAR(10)` | `web` or `native` |
| `name` | `VARCHAR(255)` | Display name |
| `client_uri` | `TEXT` null | Home page |
| `logo_uri` | `TEXT` null | Logo (the built-in pages do not show it) |
| `redirect_uris` | `TEXT` | JSON list |
| `grant_types` | `TEXT` | JSON list |
| `scopes` | `TEXT` null | JSON list of allowed scopes. `NULL` means any |
| `token_endpoint_auth_method` | `VARCHAR(30)` | `none`, `client_secret_basic` or `client_secret_post` |
| `secret_hash` | `CHAR(64)` null | SHA-256 of the client secret |
| `allow_introspection` | `TINYINT(1)` | May call `/introspect` |
| `metadata` | `TEXT` null | The registration request or metadata document |
| `metadata_fetched_at` | `DATETIME` null | When the document was fetched |
| `metadata_expires_at` | `DATETIME` null | When to fetch it again |
| `last_used_at` | `DATETIME` null | Last token request or token use |
| `revoked_at` | `DATETIME` null | When the client was revoked |
| `created`, `modified` | `DATETIME` | Row times |

### `oauth_authorization_codes`

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `CHAR(36)` primary key | Internal UUID |
| `code_hash` | `CHAR(64)` unique | SHA-256 of the code |
| `oauth_client_id` | `CHAR(36)` | Client `id`. Foreign key, `ON DELETE CASCADE` |
| `subject` | `VARCHAR(255)` | The person |
| `redirect_uri` | `TEXT` | The URI the code was sent to |
| `resource` | `TEXT` | Canonical resource |
| `scopes` | `TEXT` | JSON list. Contains `offline_access` when it was requested |
| `code_challenge` | `VARCHAR(128)` | PKCE S256 challenge |
| `family_id` | `CHAR(36)` null | The family issued from the code, set when it is used |
| `expires_at` | `DATETIME` | Expiry |
| `used_at` | `DATETIME` null | When it was exchanged |
| `created` | `DATETIME` | Row time |

Indexes: the unique `code_hash`, and plain indexes on `oauth_client_id`, `expires_at` (serves `prune()`)
and `subject` (serves `deleteCodesBySubject()`).

### `oauth_tokens`

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `CHAR(36)` primary key | Internal UUID |
| `token_hash` | `CHAR(64)` unique | SHA-256 of the token |
| `type` | `VARCHAR(10)` | `access`, `refresh` or `personal` |
| `family_id` | `CHAR(36)` | Tokens of one authorization share it |
| `parent_id` | `CHAR(36)` null | The refresh token whose rotation issued this token |
| `oauth_client_id` | `CHAR(36)` null | Client `id`. `NULL` for personal tokens. Foreign key, `ON DELETE CASCADE` |
| `subject` | `VARCHAR(255)` | The person, or the `client_id` for client credentials |
| `subject_type` | `VARCHAR(10)` | `user` or `client` |
| `resource` | `TEXT` | Canonical resource |
| `scopes` | `TEXT` | JSON list of granted scopes |
| `name` | `VARCHAR(255)` null | Name of a personal token |
| `expires_at` | `DATETIME` null | Expiry |
| `used_at` | `DATETIME` null | When a refresh token was rotated |
| `revoked_at` | `DATETIME` null | Revocation |
| `last_used_at` | `DATETIME` null | Last use at a resource (updated at most once a minute) |
| `family_started_at` | `DATETIME` null | When the family began |
| `rotation_seal` | `TEXT` null | On a refresh token issued by a rotation, the values of its pair encrypted with the rotated token; cleared when it is rotated |
| `created`, `modified` | `DATETIME` | Row times |

Indexes: the unique `token_hash`, and plain indexes on `family_id`, `(subject, subject_type)`,
`oauth_client_id`, `expires_at` and `revoked_at` (the last two serve `prune()`).

### `oauth_consents`

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `CHAR(36)` primary key | Internal UUID |
| `subject` | `VARCHAR(255)` | The person |
| `oauth_client_id` | `CHAR(36)` | Client `id`. Foreign key, `ON DELETE CASCADE` |
| `resource` | `TEXT` | Canonical resource |
| `resource_hash` | `CHAR(64)` | SHA-256 of `resource`, part of the unique key |
| `scopes` | `TEXT` | JSON list of accepted scopes |
| `created`, `modified` | `DATETIME` | Row times |

The pair `(subject, oauth_client_id, resource_hash)` is unique.

## Upgrading the schema

`PdoStorage::createTables()` runs `CREATE TABLE IF NOT EXISTS`, and on SQLite and PostgreSQL also
`CREATE INDEX IF NOT EXISTS` (MySQL and MariaDB declare their indexes inside `CREATE TABLE`). It never
alters a table that already exists, so a new version of the library does not change your tables by
itself. The policy:

- The schema files shipped in `1.0.0` are the baseline. Install them as they are on a new database.
- A release that needs a schema change ships it as SQL files under `schema/upgrades/`, one per driver
  and named by the version that introduced it (for example `schema/upgrades/1.1.0-mysql.sql`). The
  changelog of that release says so. Run the files of every version between yours and the new one, in
  order, before deploying the new code.
- Each upgrade file is meant to run once. Take a backup first.
- `1.1.0`: `schema/upgrades/1.1.0-<driver>.sql` replaces the index `oauth_tokens_family_id` with
  `oauth_tokens_family_id_revoked_at` on `(family_id, revoked_at)`. On MySQL and MariaDB, without it, several
  simultaneous exchanges of one authorization code deadlock and leave tokens alive that had to be revoked. On SQLite
  and PostgreSQL `createTables()` adds the new index next to the old one, which the file then drops.
- A database created by `1.0.0-beta1` lacks the column `rotation_seal` of `oauth_tokens` (with your
  table prefix if it is not `oauth_`). Add it once, on every driver:

  ```sql
  ALTER TABLE oauth_tokens ADD COLUMN rotation_seal TEXT NULL;
  ```
- A database created from a pre-release commit lacks the index `oauth_authorization_codes_subject`
  (`1.0.0-beta1` added it for the revocation of pending codes). Everything works without it, only
  slower on a large codes table. On SQLite and PostgreSQL, `createTables()` adds it. On MySQL and
  MariaDB the index is part of the `CREATE TABLE IF NOT EXISTS` that skips an existing table, so add it
  once by hand (with your table prefix if it is not `oauth_`):

  ```sql
  CREATE INDEX oauth_authorization_codes_subject ON oauth_authorization_codes (subject);
  ```
