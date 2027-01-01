<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('sentinel_trusted_devices', function (Blueprint $table) {
            $table->id();
            $table->string('authenticatable_type');
            $table->unsignedBigInteger('authenticatable_id');
            $table->string('token_hash', 64);
            $table->string('credentials_fingerprint', 64);
            $table->string('name')->nullable();
            $table->string('ip_address', 45)->nullable();
            $table->timestamp('last_used_at')->nullable();
            $table->timestamp('expires_at');
            $table->timestamps();
            $table->unique(['authenticatable_type', 'authenticatable_id', 'token_hash'], 'sentinel_trusted_devices_auth_token_unique');
            $table->index('expires_at', 'sentinel_trusted_devices_expires_at_idx');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('sentinel_trusted_devices');
    }
};
