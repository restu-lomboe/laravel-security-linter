<?php

namespace Developerawam\SecurityLinter\Analyzers;

use Developerawam\SecurityLinter\Support\ScanResult;

/**
 * Detects hardcoded credentials, API keys, and secrets in PHP source files.
 */
class ExposedCredentialsAnalyzer extends AbstractAnalyzer
{
    public function rule(): string { return 'exposed-credentials'; }
    public function name(): string { return 'Exposed Credentials / Hardcoded Secrets'; }
    public function severity(): string { return 'critical'; }

    protected array $patterns = [
        // Hardcoded passwords / secrets in variable assignments
        '/(?:password|passwd|secret|api_key|apikey|token|auth_token)\s*=\s*["\'][^"\']{6,}["\']/i',
        // AWS keys
        '/AKIA[0-9A-Z]{16}/',
        // Generic bearer/access tokens
        '/["\'](?:Bearer|Token)\s+[A-Za-z0-9\-_]{20,}["\']/',
        // Private keys in source
        '/-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/',
        // .env() calls that return a fallback literal (bypasses env rotation)
        '/env\s*\(\s*["\'][^"\']+["\']\s*,\s*["\'][^"\']{8,}["\']\s*\)/',
    ];

    public function analyze(string $filePath, string $source): array
    {
        $results = [];

        // Skip .env files themselves — they are expected to have these values
        if (str_ends_with($filePath, '.env') || str_ends_with($filePath, '.env.example')) {
            return [];
        }

        foreach ($this->patterns as $pattern) {
            foreach ($this->matchLines($source, $pattern) as $hit) {
                $results[] = $this->result(
                    $filePath, $hit['line'],
                    'Potential hardcoded credential or secret detected.',
                    $this->redactSnippet($hit['full_line']),
                    'Move secrets to .env and access via config() or env().',
                );
            }
        }

        return $results;
    }

    /** Partially redact the snippet so it's not echoed back in reports */
    private function redactSnippet(string $line): string
    {
        return preg_replace('/(["\'])(.{3}).+(.{3})\1/', '$1$2***$3$1', $line) ?? $line;
    }
}
