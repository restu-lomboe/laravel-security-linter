<?php

namespace Developerawam\SecurityLinter;

use Developerawam\SecurityLinter\Analyzers\Contracts\AnalyzerInterface;
use Developerawam\SecurityLinter\Support\ScanResult;
use Illuminate\Filesystem\Filesystem;
use Symfony\Component\Finder\Finder;

class SecurityLinter
{
    /** @var AnalyzerInterface[] */
    protected array $analyzers = [];

    public function __construct(
        protected array $config,
        protected Filesystem $files,
    ) {}

    public function registerAnalyzer(AnalyzerInterface $analyzer): static
    {
        $this->analyzers[] = $analyzer;

        return $this;
    }

    /**
     * Run all enabled analyzers against the target paths.
     *
     * @return ScanResult[]
     */
    public function scan(?array $paths = null): array
    {
        $paths ??= $this->config['scan_paths'] ?? [app_path()];
        $results = [];

        $files = $this->collectPhpFiles($paths);

        foreach ($files as $file) {
            $source = $this->files->get($file->getRealPath());

            foreach ($this->analyzers as $analyzer) {
                $rule = $analyzer->rule();

                if (! ($this->config['rules'][$rule]['enabled'] ?? true)) {
                    continue;
                }

                $findings = $analyzer->analyze($file->getRealPath(), $source);

                foreach ($findings as $finding) {
                    $results[] = $finding;
                }
            }
        }

        return $results;
    }

    protected function collectPhpFiles(array $paths): Finder
    {
        $excluded = $this->config['exclude_paths'] ?? [];

        return Finder::create()
            ->files()
            ->name('*.php')
            ->in($paths)
            ->exclude($excluded);
    }

    public function getConfig(): array
    {
        return $this->config;
    }
}
