<?php

namespace Developerawam\SecurityLinter\Tests;

use Developerawam\SecurityLinter\SecurityLinterServiceProvider;
use Orchestra\Testbench\TestCase as Orchestra;

class TestCase extends Orchestra
{
    protected function getPackageProviders($app): array
    {
        return [
            SecurityLinterServiceProvider::class,
        ];
    }

    protected function getEnvironmentSetUp($app): void
    {
        config()->set('security-linter.scan_paths', [__DIR__.'/Fixtures']);
    }

    /**
     * Helper: create a temp PHP file with the given source and return its path.
     */
    protected function tempFile(string $source): string
    {
        $path = sys_get_temp_dir().'/linter_test_'.uniqid().'.php';
        file_put_contents($path, $source);

        return $path;
    }
}
