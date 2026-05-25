<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Paths to Scan
    |--------------------------------------------------------------------------
    */
    'scan_paths' => [
        app_path(),
        base_path('routes'),
        app_path('Livewire'),
    ],

    /*
    |--------------------------------------------------------------------------
    | Excluded Paths
    |--------------------------------------------------------------------------
    */
    'exclude_paths' => [
        'vendor',
        'storage',
        'bootstrap',
    ],

    /*
    |--------------------------------------------------------------------------
    | Minimum Severity
    |--------------------------------------------------------------------------
    | Available: info | low | medium | high | critical
    */
    'min_severity' => env('SECURITY_LINTER_MIN_SEVERITY', 'info'),

    /*
    |--------------------------------------------------------------------------
    | Rules
    |--------------------------------------------------------------------------
    */
    'rules' => [
        'mass-assignment'     => ['enabled' => true],
        'raw-sql-injection'   => ['enabled' => true],
        'missing-validation'  => ['enabled' => true],
        'exposed-credentials' => ['enabled' => true],
        'missing-csrf'        => ['enabled' => true],
        'idor'                => ['enabled' => true],
        'missing-rate-limit'  => ['enabled' => true],
        'livewire-security'   => ['enabled' => true],
    ],

    /*
    |--------------------------------------------------------------------------
    | Web Report Route
    |--------------------------------------------------------------------------
    | prefix  — URL prefix, defaults to "security-linter"
    |           → accessible at: /security-linter/report
    |
    | gate    — Optional callable(Request): bool that controls access.
    |           When null, the report is only available in local/debug.
    |
    | Examples:
    |   'gate' => fn($req) => $req->user()?->isSuperAdmin(),
    |   'gate' => fn($req) => in_array($req->ip(), ['127.0.0.1']),
    */
    'route' => [
        'prefix'     => env('SECURITY_LINTER_ROUTE_PREFIX', 'security-linter'),
        'gate'       => null,
        'middleware' => [],
    ],

    /*
    |--------------------------------------------------------------------------
    | Livewire Integration
    |--------------------------------------------------------------------------
    | Set to true if your app has Livewire installed (v2, v3, or future v13+).
    | When enabled, the service provider registers a Livewire-compatible
    | layout wrapper so the report view works inside @extends layouts.
    */
    'livewire' => [
        'enabled' => env('SECURITY_LINTER_LIVEWIRE', false),
    ],

    /*
    |--------------------------------------------------------------------------
    | CI / Fail Threshold
    |--------------------------------------------------------------------------
    */
    'fail_on_severity' => env('SECURITY_LINTER_FAIL_ON', 'critical'),

];
