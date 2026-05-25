<?php

namespace Developerawam\SecurityLinter\Analyzers;

use Developerawam\SecurityLinter\Support\ScanResult;

/**
 * Detects controller methods that accept a Request but never call
 * validate(), validated(), or a FormRequest.
 */
class MissingValidationAnalyzer extends AbstractAnalyzer
{
    public function rule(): string { return 'missing-validation'; }
    public function name(): string { return 'Missing Request Validation'; }
    public function severity(): string { return 'high'; }

    public function analyze(string $filePath, string $source): array
    {
        $results = [];

        // Only check files that look like controllers
        if (! str_contains($filePath, 'Controller') && ! str_contains($filePath, 'controller')) {
            return [];
        }

        // Match store/update/destroy-style methods that receive Request
        $methodPattern = '/public\s+function\s+(\w+)\s*\([^)]*Illuminate\\\\Http\\\\Request\s+\$\w+/';
        preg_match_all($methodPattern, $source, $methodMatches, PREG_OFFSET_CAPTURE);

        foreach ($methodMatches[0] as $index => $match) {
            $methodName = $methodMatches[1][$index][0];
            $offset     = $match[1];

            // Extract method body (crude but sufficient for static analysis)
            $body = $this->extractMethodBody($source, $offset);

            $hasValidation = str_contains($body, '->validate(')
                || str_contains($body, '->validated()')
                || str_contains($body, 'Validator::make')
                || str_contains($body, '->validated');

            if (! $hasValidation) {
                $line = substr_count(substr($source, 0, $offset), "\n") + 1;
                $results[] = $this->result(
                    $filePath, $line,
                    "Method \"{$methodName}\" accepts a Request but has no validation.",
                    "public function {$methodName}(Request \$request)",
                    'Call $request->validate([...]) or use a dedicated FormRequest class.',
                );
            }
        }

        return $results;
    }

    private function extractMethodBody(string $source, int $offset): string
    {
        $start = strpos($source, '{', $offset);
        if ($start === false) {
            return '';
        }

        $depth  = 0;
        $length = strlen($source);

        for ($i = $start; $i < $length; $i++) {
            if ($source[$i] === '{') {
                $depth++;
            } elseif ($source[$i] === '}') {
                $depth--;
                if ($depth === 0) {
                    return substr($source, $start, $i - $start + 1);
                }
            }
        }

        return '';
    }
}
