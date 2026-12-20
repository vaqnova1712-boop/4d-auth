<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

// Same tables as sql/postgres.sql and the Node and Python packages. Times are Unix milliseconds.
return new class extends Migration
{
    public function getConnection(): ?string
    {
        return config('fourd.connection');
    }

    public function up(): void
    {
        Schema::create('fourd_reg_challenges', function (Blueprint $t) {
            $t->string('user_id', 255)->primary();
            $t->string('challenge', 64);
            $t->bigInteger('expires_at');
        });

        Schema::create('fourd_credentials', function (Blueprint $t) {
            $t->string('id', 512)->primary();
            $t->string('user_id', 255)->index();
            $t->text('public_key');
            $t->integer('alg');
            $t->bigInteger('sign_count')->default(0);
            $t->text('transports');
            $t->bigInteger('created_at');
        });

        Schema::create('fourd_secrets', function (Blueprint $t) {
            $t->string('user_id', 255)->primary();
            $t->text('hash');
            $t->integer('fails')->default(0);
            $t->bigInteger('locked_until')->nullable();
        });

        Schema::create('fourd_transactions', function (Blueprint $t) {
            $t->string('id', 64)->primary();
            $t->string('user_id', 255)->index();
            $t->string('payee', 255);
            $t->bigInteger('amount');
            $t->string('currency', 3);
            $t->string('nonce', 32);
            $t->bigInteger('issued_at');
            $t->bigInteger('expires_at');
            $t->string('status', 16)->default('pending');
            $t->string('credential_id', 512)->nullable();
            $t->text('client_data_json')->nullable();
            $t->text('authenticator_data')->nullable();
            $t->text('signature')->nullable();
            $t->string('approval_hash', 64)->nullable();
            $t->bigInteger('approved_at')->nullable();
        });

        Schema::create('fourd_ledger', function (Blueprint $t) {
            $t->bigInteger('idx')->primary();
            $t->string('prev_hash', 64);
            $t->string('approval_hash', 64);
            $t->string('tx_id', 64)->unique();
            $t->bigInteger('created_at');
            $t->string('hash', 64)->unique();
        });
    }

    public function down(): void
    {
        foreach (['fourd_ledger', 'fourd_transactions', 'fourd_secrets', 'fourd_credentials', 'fourd_reg_challenges'] as $table) {
            Schema::dropIfExists($table);
        }
    }
};
