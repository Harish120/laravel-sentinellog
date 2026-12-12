<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * The 2FA secret column used to be VARCHAR(255), but an encrypted secret
 * (the `encrypted` cast the README recommends) is 256 characters. Strict
 * MySQL and PostgreSQL rejected the save; non-strict MySQL silently
 * truncated it, leaving a secret that can never be decrypted. This widens
 * the column to TEXT on installs that already ran the original migration.
 *
 * Written as plain SQL per driver so it works on every supported Laravel
 * version without doctrine/dbal. SQLite does not enforce VARCHAR lengths,
 * so it needs no change.
 */
return new class extends Migration
{
    public function up(): void
    {
        if (! Schema::hasTable('users') || ! Schema::hasColumn('users', 'two_factor_secret')) {
            return;
        }

        $connection = DB::connection();
        $grammar    = $connection->getQueryGrammar();
        $table      = $grammar->wrapTable('users');
        $column     = $grammar->wrap('two_factor_secret');

        match ($connection->getDriverName()) {
            'mysql', 'mariadb' => $connection->statement("ALTER TABLE {$table} MODIFY {$column} TEXT NULL"),
            'pgsql'            => $connection->statement("ALTER TABLE {$table} ALTER COLUMN {$column} TYPE TEXT"),
            'sqlsrv'           => $connection->statement("ALTER TABLE {$table} ALTER COLUMN {$column} NVARCHAR(MAX) NULL"),
            default            => null,
        };
    }

    public function down(): void
    {
        // Narrowing the column again would truncate encrypted secrets and
        // lock users out of 2FA, so this migration is not reversed.
    }
};
