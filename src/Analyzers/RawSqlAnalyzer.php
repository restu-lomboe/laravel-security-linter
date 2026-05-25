<?php

namespace Developerawam\SecurityLinter\Analyzers;

use Developerawam\SecurityLinter\Support\ScanResult;

/**
 * Detects raw SQL queries that concatenate variables without binding,
 * which is a common SQL injection vector.
 */
class RawSqlAnalyzer extends AbstractAnalyzer
{
    public function rule(): string { return 'raw-sql-injection'; }
    public function name(): string { return 'Raw SQL Injection'; }
    public function severity(): string { return 'critical'; }

    /** Patterns that indicate unsafe raw query construction */
    protected array $patterns = [
        // DB::statement / DB::select with string concatenation
        '/DB::(statement|select|insert|update|delete|unprepared)\s*\(\s*["\'].*\.\s*\$/',
        // whereRaw / selectRaw / orderByRaw with variable concatenation
        '/(?:whereRaw|selectRaw|orderByRaw|groupByRaw|havingRaw)\s*\(\s*["\'].*\.\s*\$/',
        // DB::statement using sprintf without parameterized bindings
        '/DB::\w+\s*\(\s*sprintf\s*\(/',
    ];

    public function analyze(string $filePath, string $source): array
    {
        $results = [];

        foreach ($this->patterns as $pattern) {
            foreach ($this->matchLines($source, $pattern) as $hit) {
                $results[] = $this->result(
                    $filePath, $hit['line'],
                    'Raw SQL query built with string concatenation or sprintf — potential SQL injection.',
                    $hit['full_line'],
                    'Use parameterized bindings: DB::select("SELECT * FROM users WHERE id = ?", [$id])',
                );
            }
        }

        return $results;
    }
}
