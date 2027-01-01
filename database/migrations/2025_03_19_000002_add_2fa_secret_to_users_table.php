<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Columns for the package's own 2FA. The package only reads them through
 * TwoFactorAuthenticatable, so an app can store the secret elsewhere.
 *
 * Laravel Fortify (and Jetstream and the starter kits built on it) publishes
 * a migration that adds `two_factor_secret` without checking whether it
 * exists, and it runs after this one. So when Fortify is installed the
 * secret column is left to Fortify's migration.
 */
return new class extends Migration
{
    public function up(): void
    {
        $fortify = class_exists('Laravel\\Fortify\\Fortify');

        Schema::table('users', function (Blueprint $table) use ($fortify) {
            if (! $fortify && ! Schema::hasColumn('users', 'two_factor_secret')) {
                $table->text('two_factor_secret')->nullable()->after('password');
            }

            if (! Schema::hasColumn('users', 'two_factor_enabled_at')) {
                $table->timestamp('two_factor_enabled_at')->nullable();
            }
        });
    }

    public function down(): void
    {
        // Fortify's column belongs to Fortify's migration.
        $fortify = class_exists('Laravel\\Fortify\\Fortify');

        Schema::table('users', function (Blueprint $table) use ($fortify) {
            if (! $fortify && Schema::hasColumn('users', 'two_factor_secret')) {
                $table->dropColumn('two_factor_secret');
            }

            if (Schema::hasColumn('users', 'two_factor_enabled_at')) {
                $table->dropColumn('two_factor_enabled_at');
            }
        });
    }
};
