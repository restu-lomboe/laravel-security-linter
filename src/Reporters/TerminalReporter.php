<?php

namespace Developerawam\SecurityLinter\Reporters;

use Developerawam\SecurityLinter\Support\ScanResult;
use Illuminate\Console\OutputStyle;

class TerminalReporter
{
    public function __construct(protected OutputStyle $output) {}

    /** @param ScanResult[] $results */
    public function report(array $results): void
    {
        if (empty($results)) {
            $this->output->writeln('<fg=green>✔ No security issues found.</fg=green>');

            return;
        }

        $grouped = [];
        foreach ($results as $result) {
            $grouped[$result->file][] = $result;
        }

        foreach ($grouped as $file => $fileResults) {
            $this->output->writeln('');
            $this->output->writeln("<fg=white;options=bold>  {$file}</fg=white;options=bold>");

            foreach ($fileResults as $result) {
                $severityLabel = strtoupper($result->severity);
                $color         = $result->severityColor();

                $this->output->writeln(
                    "  <fg={$color}>[{$severityLabel}]</fg={$color}> Line {$result->line}: {$result->message}"
                );

                if ($result->snippet) {
                    $this->output->writeln("    <fg=gray>  {$result->snippet}</fg=gray>");
                }

                if ($result->suggestion) {
                    $this->output->writeln("    <fg=cyan>  → {$result->suggestion}</fg=cyan>");
                }
            }
        }
    }
}
