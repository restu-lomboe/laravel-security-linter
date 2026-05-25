<?php

use Developerawam\SecurityLinter\Tests\TestCase;

uses(TestCase::class);

it('renders the report page at /security-linter/report', function () {
    $this->get(route('security-linter.report'))
        ->assertOk()
        ->assertViewIs('security-linter::report')
        ->assertSee('security-linter');
});

it('returns 403 outside local/debug environment', function () {
    config(['app.env' => 'production', 'app.debug' => false]);

    $this->get(route('security-linter.report'))
        ->assertForbidden();
});

it('respects a custom gate closure', function () {
    config([
        'security-linter.route.gate' => fn ($req) => false,
        'app.env'   => 'production',
        'app.debug' => false,
    ]);

    $this->get(route('security-linter.report'))
        ->assertForbidden();
});
