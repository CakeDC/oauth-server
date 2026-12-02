<?php
declare(strict_types=1);

namespace CakeDC\OAuth\Server\Test\TestCase\Support;

use CakeDC\OAuth\Server\Support\Deadlock;
use Closure;
use PDOException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;

class DeadlockTest extends TestCase
{
    private int $calls = 0;

    private function failing(int $times, string $state, bool $wrapped = false): Closure
    {
        return function () use ($times, $state, $wrapped): string {
            if (++$this->calls <= $times) {
                $error = new PDOException('no');
                $error->errorInfo = [$state, 1, 'no'];

                throw $wrapped ? new RuntimeException('wrapped by a framework', 0, $error) : $error;
            }

            return 'done';
        };
    }

    /**
     * @return array<string, array{0: string, 1: bool}>
     */
    public static function deadlocks(): array
    {
        return [
            'MySQL, MariaDB, SQL standard' => ['40001', false],
            'PostgreSQL' => ['40P01', false],
            'inside the exception of a framework' => ['40001', true],
        ];
    }

    #[DataProvider('deadlocks')]
    public function testTheStatementThatLostADeadlockRunsAgain(string $state, bool $wrapped): void
    {
        $this->assertSame('done', Deadlock::retry($this->failing(2, $state, $wrapped), false));
        $this->assertSame(3, $this->calls);
    }

    public function testItGivesUpAfterThreeTries(): void
    {
        $this->expectException(PDOException::class);
        try {
            Deadlock::retry($this->failing(9, '40001'), false);
        } finally {
            $this->assertSame(3, $this->calls);
        }
    }

    public function testAnyOtherErrorIsNotRepeated(): void
    {
        $this->expectException(PDOException::class);
        try {
            Deadlock::retry($this->failing(1, '23000'), false);
        } finally {
            $this->assertSame(1, $this->calls);
        }
    }

    public function testNothingIsRepeatedInsideATransactionWhichTheDeadlockRolledBack(): void
    {
        $this->expectException(PDOException::class);
        try {
            Deadlock::retry($this->failing(1, '40001'), true);
        } finally {
            $this->assertSame(1, $this->calls);
        }
    }
}
