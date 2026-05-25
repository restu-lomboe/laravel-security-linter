<?php

namespace Developerawam\SecurityLinter\Support;

readonly class ScanResult
{
    public function __construct(
        public string $rule,
        public string $severity,
        public string $file,
        public int $line,
        public string $message,
        public ?string $snippet = null,
        public ?string $suggestion = null,
    ) {}

    public function toArray(): array
    {
        return [
            'rule'       => $this->rule,
            'severity'   => $this->severity,
            'file'       => $this->file,
            'line'       => $this->line,
            'message'    => $this->message,
            'snippet'    => $this->snippet,
            'suggestion' => $this->suggestion,
        ];
    }

    public function severityColor(): string
    {
        return match ($this->severity) {
            'critical' => 'red',
            'high'     => 'yellow',
            'medium'   => 'cyan',
            'low'      => 'blue',
            default    => 'white',
        };
    }
}
