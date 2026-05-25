<?php

use Developerawam\SecurityLinter\Http\Controllers\ReportController;
use Developerawam\SecurityLinter\Http\Middleware\SecurityLinterMiddleware;
use Illuminate\Support\Facades\Route;

Route::middleware(SecurityLinterMiddleware::class)
    ->prefix(config('security-linter.route.prefix', 'security-linter'))
    ->name('security-linter.')
    ->group(function () {

        Route::get('report', ReportController::class)
            ->name('report');

    });
