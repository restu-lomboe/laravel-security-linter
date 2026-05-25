<?php

namespace Developerawam\SecurityLinter;

use Developerawam\SecurityLinter\Commands\SecurityLintCommand;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\ServiceProvider;

class SecurityLinterServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(
            __DIR__.'/../config/security-linter.php',
            'security-linter'
        );

        $this->app->singleton(SecurityLinter::class, function ($app) {
            return new SecurityLinter(
                config('security-linter'),
                $app->make('files')
            );
        });
    }

    public function boot(): void
    {
        // ── Views ────────────────────────────────────────────────────────────
        $this->loadViewsFrom(__DIR__.'/../resources/views', 'security-linter');

        // ── Blade components  ─────────────────────────────────────────────────
        Blade::componentNamespace(
            'Developerawam\\SecurityLinter\\View\\Components',
            'security-linter'
        );

        // ── Routes ───────────────────────────────────────────────────────────
        // Only register web routes when running in HTTP context (not CLI-only)
        if (! $this->app->runningInConsole() || $this->app->runningUnitTests()) {
            $this->loadRoutesFrom(__DIR__.'/../routes/web.php');
        }

        if ($this->app->runningInConsole()) {
            // ── Publishable assets ────────────────────────────────────────────
            $this->publishes([
                __DIR__.'/../config/security-linter.php' => config_path('security-linter.php'),
            ], 'security-linter-config');

            $this->publishes([
                __DIR__.'/../resources/views' => resource_path('views/vendor/security-linter'),
            ], 'security-linter-views');

            // ── Artisan commands ──────────────────────────────────────────────
            $this->commands([
                SecurityLintCommand::class,
            ]);
        }

        // ── Livewire compatibility ────────────────────────────────────────────
        // Works with Livewire v2, v3, and future v13+ — all share the same
        // component registration API at the service provider level.
        if (config('security-linter.livewire.enabled') && class_exists(\Livewire\Livewire::class)) {
            // No Livewire components shipped by default; this hook lets consumers
            // register their own extensions without touching the package source.
            $this->app['events']->dispatch(
                'security-linter:livewire-boot',
                [\Livewire\Livewire::class]
            );
        }
    }
}
