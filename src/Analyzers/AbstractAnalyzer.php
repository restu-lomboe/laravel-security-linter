<?php

namespace Developerawam\SecurityLinter\Analyzers;

use Developerawam\SecurityLinter\Analyzers\Contracts\AnalyzerInterface;
use Developerawam\SecurityLinter\Support\ScanResult;

abstract class AbstractAnalyzer implements AnalyzerInterface
{
    /**
     * Build a ScanResult from a regex match.
     */
    protected function result(
        string $filePath,
        int $line,
        string $message,
        ?string $snippet = null,
        ?string $suggestion = null,
    ): ScanResult {
        return new ScanResult(
            rule: $this->rule(),
            severity: $this->severity(),
            file: $filePath,
            line: $line,
            message: $message,
            snippet: $snippet,
            suggestion: $suggestion,
        );
    }

    /**
     * Scan source with a regex pattern and return line-aware matches.
     *
     * @return array<array{line: int, match: string, full_line: string}>
     */
    protected function matchLines(string $source, string $pattern): array
    {
        $hits = [];
        $lines = explode("\n", $source);

        foreach ($lines as $index => $lineContent) {
            if (preg_match($pattern, $lineContent, $matches)) {
                $hits[] = [
                    'line'      => $index + 1,
                    'match'     => $matches[0],
                    'full_line' => trim($lineContent),
                ];
            }
        }

        return $hits;
    }
}
