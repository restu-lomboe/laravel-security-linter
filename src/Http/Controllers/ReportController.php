<?php

namespace Developerawam\SecurityLinter\Http\Controllers;

use Developerawam\SecurityLinter\Analyzers\DdosProtectionAnalyzer;
use Developerawam\SecurityLinter\Analyzers\ExposedCredentialsAnalyzer;
use Developerawam\SecurityLinter\Analyzers\IdorAnalyzer;
use Developerawam\SecurityLinter\Analyzers\LivewireAnalyzer;
use Developerawam\SecurityLinter\Analyzers\MassAssignmentAnalyzer;
use Developerawam\SecurityLinter\Analyzers\MissingCsrfAnalyzer;
use Developerawam\SecurityLinter\Analyzers\MissingValidationAnalyzer;
use Developerawam\SecurityLinter\Analyzers\RawSqlAnalyzer;
use Developerawam\SecurityLinter\SecurityLinter;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Symfony\Component\Finder\Finder;

class ReportController extends Controller
{
    protected array $analyzerMap = [
        'mass-assignment'     => MassAssignmentAnalyzer::class,
        'raw-sql-injection'   => RawSqlAnalyzer::class,
        'missing-validation'  => MissingValidationAnalyzer::class,
        'exposed-credentials' => ExposedCredentialsAnalyzer::class,
        'missing-csrf'        => MissingCsrfAnalyzer::class,
        'idor'                => IdorAnalyzer::class,
        'missing-rate-limit'  => DdosProtectionAnalyzer::class,
        'livewire-security'   => LivewireAnalyzer::class,
    ];

    public function __invoke(Request $request)
    {
        // Always create a fresh instance — never use the singleton here,
        // as repeated registerAnalyzer() calls would accumulate analyzers
        // across requests and produce duplicate/incorrect results.
        $linter = new SecurityLinter(config('security-linter'), app('files'));

        foreach ($this->analyzerMap as $rule => $class) {
            if (config("security-linter.rules.{$rule}.enabled", true)) {
                $linter->registerAnalyzer(new $class());
            }
        }

        $results = $linter->scan();

        // Apply min_severity filter — same behaviour as CLI --severity flag
        $order       = ['info' => 0, 'low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 4];
        $minSeverity = config('security-linter.min_severity', 'info');
        $floor       = $order[$minSeverity] ?? 0;
        $results     = array_values(
            array_filter($results, fn ($r) => ($order[$r->severity] ?? 0) >= $floor)
        );

        // Build summary
        $summary = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0];
        foreach ($results as $r) {
            $summary[$r->severity] = ($summary[$r->severity] ?? 0) + 1;
        }

        $report = [
            'generated_at'  => now()->format('Y-m-d H:i:s T'),
            'total'         => count($results),
            'scanned_files' => $this->countScannedFiles(),
            'summary'       => $summary,
            'issues'        => array_map(fn ($r) => $r->toArray(), $results),
        ];

        return view('security-linter::report', compact('report'));
    }

    private function countScannedFiles(): int
    {
        $paths    = config('security-linter.scan_paths', [app_path()]);
        $excluded = config('security-linter.exclude_paths', []);

        try {
            return Finder::create()
                ->files()
                ->name('*.php')
                ->in($paths)
                ->exclude($excluded)
                ->count();
        } catch (\Throwable) {
            return 0;
        }
    }
}
