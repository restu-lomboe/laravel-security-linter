<?php

namespace Developerawam\SecurityLinter\Reporters;

use Developerawam\SecurityLinter\Support\ScanResult;
use Illuminate\Console\OutputStyle;

class JsonReporter
{
    public function __construct(protected OutputStyle $output) {}

    /** @param ScanResult[] $results */
    public function report(array $results, ?string $outputPath = null): void
    {
        $payload = [
            'generated_at' => now()->toIso8601String(),
            'total'        => count($results),
            'summary'      => $this->summarize($results),
            'issues'       => array_map(fn ($r) => $r->toArray(), $results),
        ];

        $json = json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

        if ($outputPath) {
            file_put_contents($outputPath, $json);
            $this->output->writeln("<fg=green>Report written to: {$outputPath}</fg=green>");
        } else {
            $this->output->writeln($json);
        }
    }

    private function summarize(array $results): array
    {
        $summary = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0];
        foreach ($results as $r) {
            $summary[$r->severity] = ($summary[$r->severity] ?? 0) + 1;
        }

        return $summary;
    }
}
