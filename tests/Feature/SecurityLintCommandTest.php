<?php

use Developerawam\SecurityLinter\Tests\TestCase;

uses(TestCase::class);

it('runs lint:security without error', function () {
    $this->artisan('lint:security')
        ->assertExitCode(0);
});

it('exits with failure when --fail-on-critical is set and critical issues exist', function () {
    // Write a vulnerable file into the scan path
    $dir  = sys_get_temp_dir().'/linter_feature_'.uniqid();
    mkdir($dir);
    file_put_contents($dir.'/VulnerableModel.php', '<?php class Bad extends Model {}');

    $this->artisan('lint:security', [
        '--path'            => [$dir],
        '--fail-on-critical' => true,
    ])->assertExitCode(1);

    // Cleanup
    unlink($dir.'/VulnerableModel.php');
    rmdir($dir);
});
