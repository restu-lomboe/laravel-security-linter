<?php

namespace Developerawam\SecurityLinter\Analyzers\Contracts;

use Developerawam\SecurityLinter\Support\ScanResult;

interface AnalyzerInterface
{
    /**
     * Unique rule identifier, e.g. "mass-assignment".
     */
    public function rule(): string;

    /**
     * Human-readable name shown in the report.
     */
    public function name(): string;

    /**
     * Severity level: critical | high | medium | low | info.
     */
    public function severity(): string;

    /**
     * Analyze a single PHP file and return an array of findings.
     *
     * @return ScanResult[]
     */
    public function analyze(string $filePath, string $source): array;
}
