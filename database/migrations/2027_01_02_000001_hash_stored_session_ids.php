<?php

declare(strict_types=1);

use Harryes\SentinelLog\Support\SessionReference;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Before 1.6.0 the package stored raw session IDs. Anyone who could read the
 * database or a backup could copy one into a cookie and take over a session
 * that was still open. This replaces each stored ID with the keyed hash the
 * package now uses (SessionReference::trackingId()).
 *
 * Safe to run more than once: values that already are hashes are skipped.
 * On a large authentication log it takes a while; pruning old rows first
 * (`php artisan sentinel-log:prune`) makes it quicker. Rolling back does not
 * restore the raw IDs, which is the point.
 */
return new class extends Migration
{
    public function up(): void
    {
        $tables = [
            (string) config('sentinel-log.table_name', 'authentication_logs'),
            'sentinel_sessions',
            'location_verifications',
        ];

        foreach ($tables as $table) {
            if (Schema::hasTable($table) && Schema::hasColumn($table, 'session_id')) {
                $this->hashColumn($table);
            }
        }
    }

    public function down(): void
    {
        // The raw session IDs can't be recovered from their hashes.
    }

    private function hashColumn(string $table): void
    {
        DB::table($table)
            ->select(['id', 'session_id'])
            ->whereNotNull('session_id')
            ->orderBy('id')
            ->chunkById(500, function ($rows) use ($table) {
                foreach ($rows as $row) {
                    $raw = (string) $row->session_id;

                    if ($raw === '' || SessionReference::isTrackingId($raw)) {
                        continue;
                    }

                    DB::table($table)->where('id', $row->id)->update(['session_id' => SessionReference::trackingId($raw)]);
                }
            });
    }
};
