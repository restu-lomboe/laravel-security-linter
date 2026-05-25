<?php

namespace Developerawam\SecurityLinter\Analyzers;

use Developerawam\SecurityLinter\Support\ScanResult;

/**
 * Detects routes and controllers that are potentially exposed to DDoS/abuse
 * due to missing rate limiting middleware or throttle configuration.
 */
class DdosProtectionAnalyzer extends AbstractAnalyzer
{
    public function rule(): string { return 'missing-rate-limit'; }
    public function name(): string { return 'Missing Rate Limiting (DDoS exposure)'; }
    public function severity(): string { return 'medium'; }

    /** Sensitive route name patterns that should always be rate-limited */
    protected array $sensitiveRoutePatterns = [
        '/Route::\w+\s*\(["\'].*(?:login|register|password|auth|verify|otp|2fa|reset).*["\']/i',
        '/Route::\w+\s*\(["\'].*(?:export|download|report|bulk|import).*["\']/i',
    ];

    public function analyze(string $filePath, string $source): array
    {
        $results = [];

        // Only check route files
        $isRouteFile = str_contains($filePath, '/routes/')
            || str_contains($filePath, 'routes.php')
            || str_contains($filePath, 'api.php')
            || str_contains($filePath, 'web.php');

        if ($isRouteFile) {
            $results = array_merge($results, $this->analyzeRouteFile($source, $filePath));
        }

        // Check controllers using RateLimiter facade directly
        $results = array_merge($results, $this->analyzeController($source, $filePath));

        return $results;
    }

    private function analyzeRouteFile(string $source, string $filePath): array
    {
        $results = [];
        $lines   = explode("\n", $source);

        foreach ($this->sensitiveRoutePatterns as $pattern) {
            foreach ($this->matchLines($source, $pattern) as $hit) {
                // Look in surrounding context for throttle middleware
                $lineIndex = $hit['line'] - 1;
                $context   = implode("\n", array_slice($lines, max(0, $lineIndex - 3), 8));

                $hasThrottle = str_contains($context, 'throttle')
                    || str_contains($context, 'RateLimiter')
                    || str_contains($context, 'rate_limit');

                if (! $hasThrottle) {
                    $results[] = $this->result(
                        $filePath, $hit['line'],
                        'Sensitive route detected without rate limiting middleware.',
                        $hit['full_line'],
                        "Add ->middleware('throttle:10,1') or a named limiter via RateLimiter::for().",
                    );
                }
            }
        }

        return $results;
    }

    private function analyzeController(string $source, string $filePath): array
    {
        $results = [];

        // Expensive operations called without any rate-limiting guard
        $expensivePatterns = [
            '/Mail::(?:send|queue|to)\s*\(/',
            '/Notification::(?:send|sendNow)\s*\(/',
            '/Storage::(?:put|putFile|upload)\s*\(/',
        ];

        foreach ($expensivePatterns as $pattern) {
            foreach ($this->matchLines($source, $pattern) as $hit) {
                $lines     = explode("\n", $source);
                $lineIndex = $hit['line'] - 1;
                $context   = implode("\n", array_slice($lines, max(0, $lineIndex - 10), 20));

                $hasGuard = str_contains($context, 'RateLimiter')
                    || str_contains($context, 'throttle')
                    || str_contains($context, 'tooManyAttempts');

                if (! $hasGuard) {
                    $results[] = $this->result(
                        $filePath, $hit['line'],
                        'Potentially expensive operation (mail/notification/storage) without rate-limit guard.',
                        $hit['full_line'],
                        'Wrap with RateLimiter::attempt() or move to a queued job with throttling.',
                    );
                }
            }
        }

        return $results;
    }
}
