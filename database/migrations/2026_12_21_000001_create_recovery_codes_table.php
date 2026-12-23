<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('sentinel_recovery_codes', function (Blueprint $table) {
            $table->id();
            $table->string('authenticatable_type');
            $table->unsignedBigInteger('authenticatable_id');
            $table->string('code_hash', 64);
            $table->timestamps();
            $table->index(['authenticatable_type', 'authenticatable_id'], 'sentinel_recovery_codes_auth_type_auth_id_idx');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('sentinel_recovery_codes');
    }
};
