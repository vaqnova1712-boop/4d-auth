<?php

namespace Vaqnova\FourDAuth\Laravel;

use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use Vaqnova\FourDAuth\Core\FourD;
use Vaqnova\FourDAuth\Core\Store;

final class FourDServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../../config/fourd.php', 'fourd');

        $this->app->singleton(Store::class, fn ($app) => new DatabaseStore($app['db']->connection(config('fourd.connection'))));

        $this->app->singleton(FourD::class, fn ($app) => new FourD(
            rpId: (string) config('fourd.rp_id'),
            origins: (array) config('fourd.origins'),
            store: $app->make(Store::class),
            rpName: config('fourd.rp_name'),
            txTtlMs: (int) config('fourd.tx_ttl_ms', 60000),
            maxFails: (int) config('fourd.max_fails', 5),
            lockMs: (int) config('fourd.lock_ms', 900000),
            onApproved: fn (array $tx) => event(new PaymentApproved($tx)),
        ));
    }

    public function boot(): void
    {
        $this->publishes([__DIR__ . '/../../config/fourd.php' => config_path('fourd.php')], 'fourd-config');
        $this->publishes([__DIR__ . '/../../database/migrations' => database_path('migrations')], 'fourd-migrations');
        $this->loadMigrationsFrom(__DIR__ . '/../../database/migrations');

        if (config('fourd.routes', true)) {
            Route::middleware((array) config('fourd.middleware', ['web', 'auth']))
                ->prefix((string) config('fourd.prefix', 'api/4d'))
                ->group(__DIR__ . '/../../routes/fourd.php');
        }
    }
}
