<?php

namespace Developerawam\SecurityLinter\Commands;

use Developerawam\SecurityLinter\Analyzers\DdosProtectionAnalyzer;
use Developerawam\SecurityLinter\Analyzers\ExposedCredentialsAnalyzer;
use Developerawam\SecurityLinter\Analyzers\IdorAnalyzer;
use Developerawam\SecurityLinter\Analyzers\LivewireAnalyzer;
use Developerawam\SecurityLinter\Analyzers\MassAssignmentAnalyzer;
use Developerawam\SecurityLinter\Analyzers\MissingCsrfAnalyzer;
use Developerawam\SecurityLinter\Analyzers\MissingValidationAnalyzer;
use Developerawam\SecurityLinter\Analyzers\RawSqlAnalyzer;
use Developerawam\SecurityLinter\Reporters\HtmlReporter;
use Developerawam\SecurityLinter\Reporters\JsonReporter;
use Developerawam\SecurityLinter\Reporters\TerminalReporter;
use Developerawam\SecurityLinter\SecurityLinter;
use Illuminate\Console\Command;

class SecurityLintCommand extends Command
{
    protected $signature = 'lint:security
        {--path=* : Specific paths to scan (defaults to config)}
        {--format=terminal : Output format: terminal | json | html}
        {--output= : File path for json/html output}
        {--severity= : Minimum severity to report: critical|high|medium|low|info}
        {--fail-on-critical : Exit with code 1 if any critical issues are found}';

    protected $description = 'Scan your Laravel application for common security vulnerabilities.';

    protected array $analyzerMap = [
        'mass-assignment'    => MassAssignmentAnalyzer::class,
        'raw-sql-injection'  => RawSqlAnalyzer::class,
        'missing-validation' => MissingValidationAnalyzer::class,
        'exposed-credentials'=> ExposedCredentialsAnalyzer::class,
        'missing-csrf'       => MissingCsrfAnalyzer::class,
        'idor'               => IdorAnalyzer::class,
        'missing-rate-limit' => DdosProtectionAnalyzer::class,
        'livewire-security'  => LivewireAnalyzer::class
    ];

    public function handle(SecurityLinter $linter): int
    {
        $this->components->info('Running Laravel Security Linter…');
        $this->newLine();

        foreach ($this->analyzerMap as $rule => $class) {
            $enabled = config("security-linter.rules.{$rule}.enabled", true);
            if ($enabled) {
                $linter->registerAnalyzer(new $class());
            }
        }

        // Show progress bar during scan
        $progress = $this->output->createProgressBar();
        $progress->start(3);

        $progress->setMessage('Scanning files…', 'status');
        $progress->advance();
        usleep(100000); // Brief animation

        $paths   = $this->option('path') ?: null;
        $progress->setMessage('Analyzing results…', 'status');
        $progress->advance();

        $results = $linter->scan($paths ?: null);
        usleep(100000);

        $minSeverity = $this->option('severity') ?? config('security-linter.min_severity', 'info');
        $results     = $this->filterBySeverity($results, $minSeverity);

        $progress->setMessage('Generating report…', 'status');
        $progress->advance();
        $progress->finish();
        $this->newLine(2);

        $format = $this->option('format');

        match ($format) {
            'json'  => (new JsonReporter($this->output))->report($results, $this->option('output')),
            'html'  => (new HtmlReporter($this->output))->report($results, $this->option('output')),
            default => null, // Skip terminal reporter, show summary instead
        };

        // Show summary report
        $this->displaySummaryReport($results);

        // Show UI report link for terminal format
        if ($format === 'terminal') {
            $this->showReportLink();
        }

        $criticalCount = count(array_filter($results, fn ($r) => $r->severity === 'critical'));

        if ($this->option('fail-on-critical') && $criticalCount > 0) {
            $this->components->error("{$criticalCount} critical issue(s) found.");

            return self::FAILURE;
        }

        return self::SUCCESS;
    }

    private function displaySummaryReport(array $results): void
    {
        $summary = [
            'critical' => 0,
            'high'     => 0,
            'medium'   => 0,
            'low'      => 0,
            'info'     => 0,
        ];

        foreach ($results as $result) {
            $summary[$result->severity] = ($summary[$result->severity] ?? 0) + 1;
        }

        $files = count(array_unique(array_map(fn ($r) => $r->file, $results)));

        $this->newLine();
        $this->line('<fg=white;bg=blue> Security Scan Report </>');
        $this->newLine();

        // Summary table
        $this->table(
            ['Severity', 'Count'],
            [
                ['<fg=red>🔴 Critical</>', $summary['critical']],
                ['<fg=yellow>🟠 High</>', $summary['high']],
                ['<fg=yellow>🟡 Medium</>', $summary['medium']],
                ['<fg=cyan>🔵 Low</>', $summary['low']],
                ['<fg=green>🟢 Info</>', $summary['info']],
                ['<fg=white>═══════════</>',''],
                ['<fg=white;options=bold>Total</>', count($results)],
            ]
        );

        $this->newLine();
        $this->components->info("Files scanned: <fg=cyan>{$files}</>");
        $this->components->info(sprintf(
            'Scan completed at <fg=cyan>%s</>',
            now()->format('Y-m-d H:i:s T')
        ));
    }

    private function showReportLink(): void
    {
        $this->newLine(2);
        $this->line('<fg=white;bg=green> 📊 VIEW INTERACTIVE REPORT </>');
        $this->newLine();

        $prefix = config('security-linter.route.prefix', 'security-linter');
        $url = url("/{$prefix}/report");

        $this->line("Open in your browser:");
        $this->line("<fg=cyan;options=bold>  {$url}</>");
        $this->newLine();
    }

    protected function filterBySeverity(array $results, string $min): array
    {
        $order = ['info' => 0, 'low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 4];
        $floor = $order[$min] ?? 0;

        return array_filter($results, fn ($r) => ($order[$r->severity] ?? 0) >= $floor);
    }
}
