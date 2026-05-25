<?php

namespace Developerawam\SecurityLinter\Analyzers;

use Developerawam\SecurityLinter\Support\ScanResult;

/**
 * Detects routes or controllers that bypass CSRF protection
 * by being added to VerifyCsrfToken's $except array,
 * or by using withoutMiddleware('csrf').
 */
class MissingCsrfAnalyzer extends AbstractAnalyzer
{
    public function rule(): string { return 'missing-csrf'; }
    public function name(): string { return 'Missing CSRF Protection'; }
    public function severity(): string { return 'high'; }

    public function analyze(string $filePath, string $source): array
    {
        $results = [];

        // Routes explicitly disabling CSRF via withoutMiddleware
        foreach ($this->matchLines($source, '/withoutMiddleware\s*\(\s*["\']?.*csrf/i') as $hit) {
            $results[] = $this->result(
                $filePath, $hit['line'],
                'Route explicitly disables CSRF middleware.',
                $hit['full_line'],
                'Remove withoutMiddleware(\'csrf\') unless this is an intentional webhook endpoint.',
            );
        }

        // VerifyCsrfToken $except containing wildcards
        foreach ($this->matchLines($source, '/protected\s+\$except\s*=\s*\[/') as $hit) {
            // Find what's in the $except array — look a few lines ahead
            $lines       = explode("\n", $source);
            $lineNum     = $hit['line'] - 1;
            $exceptBlock = '';

            for ($i = $lineNum; $i < min($lineNum + 20, count($lines)); $i++) {
                $exceptBlock .= $lines[$i];
                if (str_contains($lines[$i], ']')) {
                    break;
                }
            }

            if (str_contains($exceptBlock, "'*'") || str_contains($exceptBlock, '"*"')) {
                $results[] = $this->result(
                    $filePath, $hit['line'],
                    'CSRF $except contains a wildcard ("*") — ALL routes bypass CSRF verification.',
                    $hit['full_line'],
                    'List only the specific webhook/API routes that need CSRF exclusion.',
                );
            } elseif (! str_contains($exceptBlock, '[]') && ! str_contains($exceptBlock, '[ ]')) {
                $results[] = $this->result(
                    $filePath, $hit['line'],
                    'Some routes are excluded from CSRF verification — review if this is intentional.',
                    $hit['full_line'],
                    'Ensure only trusted webhook endpoints are in $except.',
                );
            }
        }

        return $results;
    }
}
