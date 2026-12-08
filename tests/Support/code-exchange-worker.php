<?php
declare(strict_types=1);

/**
 * Exchanges one authorization code in a process (and a database connection) of its own, for
 * ConcurrentCodeExchangeTest, with the storage calls of TokenHandler in the same order: issue a token family,
 * consume the code, and when another exchange consumed it first, revoke this family and the winner's.
 * Arguments: the client's internal id, the code's id and hash, and the moment to start (a float of microtime()).
 * The connection comes from OAUTH_EXCHANGE_DSN, OAUTH_EXCHANGE_USER and OAUTH_EXCHANGE_PASSWORD. Prints
 * `won`, `lost` or the error.
 */

use CakeDC\OAuth\Server\Clock\SystemClock;
use CakeDC\OAuth\Server\Config\Lifetimes;
use CakeDC\OAuth\Server\Owner\SubjectType;
use CakeDC\OAuth\Server\Storage\Pdo\PdoStorage;
use CakeDC\OAuth\Server\Support\Uuid;
use CakeDC\OAuth\Server\Test\Support\Fixtures;
use CakeDC\OAuth\Server\Test\Support\RecordingEventDispatcher;
use CakeDC\OAuth\Server\Token\TokenGenerator;
use CakeDC\OAuth\Server\Token\TokenIssuer;
use CakeDC\OAuth\Server\Token\TokenRevoker;

require dirname(__DIR__, 2) . '/vendor/autoload.php';

$pdo = new PDO(
    (string)getenv('OAUTH_EXCHANGE_DSN'),
    (string)getenv('OAUTH_EXCHANGE_USER'),
    (string)getenv('OAUTH_EXCHANGE_PASSWORD'),
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_TIMEOUT => 10],
);
$storage = new PdoStorage($pdo);
$clock = new SystemClock();
$events = new RecordingEventDispatcher();
$issuer = new TokenIssuer($storage, new TokenGenerator(), $clock, $events, new Lifetimes());
$revoker = new TokenRevoker($storage, $storage, $clock, $events);
$client = $storage->findClientById($argv[1] ?? '');
if ($client === null) {
    fwrite(STDOUT, "unknown client\n");
    exit(1);
}
$family = Uuid::v4();

$wait = (float)($argv[4] ?? 0) - microtime(true);
if ($wait > 0) {
    usleep((int)($wait * 1000000));
}
try {
    $issuer->issue($client, '42', SubjectType::User, Fixtures::resources()->defaultResource(), ['content:read'], $family, true);
    if ($storage->consumeCode($argv[2] ?? '', $clock->now(), $family)) {
        $answer = 'won';
    } else {
        $revoker->revokeFamily($family, 'code_reuse');
        $winner = $storage->findCodeByHash($argv[3] ?? '')?->familyId;
        if ($winner !== null && $winner !== $family) {
            $revoker->revokeFamily($winner, 'code_reuse');
        }
        $answer = 'lost';
    }
} catch (Throwable $e) {
    $answer = get_class($e) . ': ' . $e->getMessage();
}
fwrite(STDOUT, $answer . "\n");
