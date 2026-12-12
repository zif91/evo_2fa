<?php

declare(strict_types=1);

namespace Zif91\Evo2fa;

use EvolutionCMS\UserManager\Facades\UserManager as ManagerFacade;
use EvolutionCMS\UserManager\Services\UserManager;
use Illuminate\Support\ServiceProvider;
use LogicException;

final class ManagerTwoFactorServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->singleton(Factors::class, static fn ($app) => new Factors(
            $app['db']->connection(),
            (string) getenv('EVO_2FA_KEY')
        ));

        $this->app->extend('UserManager', static function (UserManager $manager) {
            if ($manager::class !== UserManager::class) {
                throw new LogicException('Conflicting UserManager extension');
            }

            return new ProtectedManager();
        });
        ManagerFacade::clearResolvedInstance('UserManager');
    }

    public function boot(): void
    {
        $this->loadViewsFrom(__DIR__.'/../resources/views', 'evo2fa');
        $this->app['events']->listen('evolution.OnManagerLoginFormRender',
            fn () => $this->app['view']->make('evo2fa::field')->render()
        );
        if (PHP_SAPI === 'cli') {
            $this->commands([Enroll::class]);
        }
    }
}
