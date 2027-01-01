<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * `sentinel-log:prune` deletes log entries by `event_at` and stale tracked
 * sessions by `last_activity`. Without an index each daily run reads the
 * whole table, which gets slow once the log holds millions of rows.
 */
return new class extends Migration
{
    public function up(): void
    {
        $logs = (string) config('sentinel-log.table_name', 'authentication_logs');

        Schema::table($logs, function (Blueprint $table) use ($logs) {
            $table->index('event_at', $logs . '_event_at_idx');
        });

        Schema::table('sentinel_sessions', function (Blueprint $table) {
            $table->index('last_activity', 'sentinel_sessions_last_activity_idx');
        });
    }

    public function down(): void
    {
        $logs = (string) config('sentinel-log.table_name', 'authentication_logs');

        if (Schema::hasTable($logs)) {
            Schema::table($logs, function (Blueprint $table) use ($logs) {
                $table->dropIndex($logs . '_event_at_idx');
            });
        }

        if (Schema::hasTable('sentinel_sessions')) {
            Schema::table('sentinel_sessions', function (Blueprint $table) {
                $table->dropIndex('sentinel_sessions_last_activity_idx');
            });
        }
    }
};
