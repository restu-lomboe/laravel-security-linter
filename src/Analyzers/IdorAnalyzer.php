<?php

namespace Developerawam\SecurityLinter\Analyzers;

use Developerawam\SecurityLinter\Support\ScanResult;

/**
 * Detects potential IDOR vulnerabilities:
 * - findOrFail / find using unvalidated route parameters without authorization check.
 * - Missing Gate / Policy calls before resource operations.
 */
class IdorAnalyzer extends AbstractAnalyzer
{
    public function rule(): string { return 'idor'; }
    public function name(): string { return 'Insecure Direct Object Reference (IDOR)'; }
    public function severity(): string { return 'high'; }

    public function analyze(string $filePath, string $source): array
    {
        $results = [];

        if (! str_contains($filePath, 'Controller') && ! str_contains($filePath, 'controller')) {
            return [];
        }

        $lines = explode("\n", $source);

        foreach ($lines as $index => $line) {
            $lineNum = $index + 1;

            // findOrFail / find with $request or route param
            if (preg_match('/(?:findOrFail|find)\s*\(\s*\$(?:request|id|[\w]+)/', $line)) {
                // Check nearby lines (within ±10) for authorize / Gate / Policy calls
                $context = implode("\n", array_slice($lines, max(0, $index - 5), 15));

                $hasAuthCheck = str_contains($context, 'authorize(')
                    || str_contains($context, 'Gate::')
                    || str_contains($context, 'can(')
                    || str_contains($context, 'cannot(')
                    || str_contains($context, 'policy(')
                    || str_contains($context, '@can');

                if (! $hasAuthCheck) {
                    $results[] = $this->result(
                        $filePath, $lineNum,
                        'Resource fetched by ID without a visible authorization check — potential IDOR.',
                        trim($line),
                        'Add $this->authorize(\'view\', $model) or Gate::authorize() before returning the resource.',
                    );
                }
            }
        }

        return $results;
    }
}
