<?php
declare(strict_types=1);

namespace CakeDC\OAuth\Server\Support;

use Closure;
use PDOException;
use Throwable;

/**
 * Runs a statement again when the database chose it as the victim of a deadlock. MySQL does that to one of several
 * concurrent revocations, and a revocation that is lost leaves tokens alive.
 *
 * Public API, for storages of your own as for `PdoStorage` and the ORM storage of cakedc/cakephp-oauth-server:
 * see docs/storage.md.
 */
final class Deadlock
{
    private const TRIES = 3;

    /**
     * `40001` is MySQL, MariaDB and the SQL standard, `40P01` PostgreSQL.
     */
    private const STATES = ['40001', '40P01'];

    /**
     * @template T
     * @param \Closure(): T $statement One statement, which changes nothing when it fails.
     * @param bool $inTransaction Whether a transaction is open: the deadlock rolled all of it back, so repeating the
     *   last statement alone would be wrong and the error goes to whoever opened it.
     * @return T
     * @throws \Throwable What $statement throws, after three deadlocks or at once for anything else.
     */
    public static function retry(Closure $statement, bool $inTransaction): mixed
    {
        for ($try = 1;; $try++) {
            try {
                return $statement();
            } catch (Throwable $e) {
                if ($inTransaction || $try === self::TRIES || !self::isDeadlock($e)) {
                    throw $e;
                }
                usleep(random_int(1_000, 10_000) * $try);
            }
        }
    }

    /**
     * Whether $error is a deadlock, also inside the exception a framework wraps it in.
     */
    private static function isDeadlock(?Throwable $error): bool
    {
        for (; $error !== null; $error = $error->getPrevious()) {
            if ($error instanceof PDOException) {
                return in_array($error->errorInfo[0] ?? $error->getCode(), self::STATES, true);
            }
        }

        return false;
    }
}
