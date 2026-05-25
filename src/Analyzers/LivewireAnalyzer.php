<?php

namespace Developerawam\SecurityLinter\Analyzers;

use Developerawam\SecurityLinter\Support\ScanResult;

/**
 * Livewire-specific analyzer.
 * Covers: mass-assignment, missing-validation, and IDOR
 * for files under app/Livewire (v2: Http/Livewire).
 *
 * Works with Livewire v2, v3, and future v13+.
 */
class LivewireAnalyzer extends AbstractAnalyzer
{
    public function rule(): string     { return 'livewire-security'; }
    public function name(): string     { return 'Livewire Component Security'; }
    public function severity(): string { return 'high'; }

    public function analyze(string $filePath, string $source): array
    {
        // Only run on Livewire component files
        if (! $this->isLivewireFile($filePath, $source)) {
            return [];
        }

        return array_merge(
            $this->checkMassAssignment($filePath, $source),
            $this->checkMissingValidation($filePath, $source),
            $this->checkIdor($filePath, $source),
        );
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private function isLivewireFile(string $filePath, string $source): bool
    {
        $path = str_replace('\\', '/', $filePath);

        return str_contains($path, '/Livewire/')
            || str_contains($path, '/Http/Livewire/')   // Livewire v2 convention
            || str_contains($source, 'extends Component')
            || str_contains($source, 'use Livewire\\Component');
    }

    // ── Mass Assignment ───────────────────────────────────────────────────────

    private function checkMassAssignment(string $filePath, string $source): array
    {
        $results = [];

        // Livewire v3+: #[Validate] attribute on public property is safe.
        // Flag public properties that hold user-controlled data and are
        // passed directly to Model::create() / update() without validation.
        foreach ($this->matchLines($source, '/(?:create|update|fill)\s*\(\s*\$this->(?!validated)\w+/') as $hit) {
            $results[] = $this->result(
                $filePath, $hit['line'],
                'Livewire component property passed directly to create/update/fill without validation.',
                $hit['full_line'],
                'Call $this->validate() first, or use the #[Validate] attribute on the property (Livewire v3+).',
            );
        }

        return $results;
    }

    // ── Missing Validation ────────────────────────────────────────────────────

    private function checkMissingValidation(string $filePath, string $source): array
    {
        $results = [];

        // Safe if component has a $rules property or #[Validate] or $validates
        $hasRulesProperty  = str_contains($source, 'protected array $rules')
            || str_contains($source, 'protected $rules')
            || str_contains($source, '#[Validate]')
            || str_contains($source, '#[Rule(');

        // Extract all public methods (Livewire actions)
        preg_match_all('/public\s+function\s+(\w+)\s*\([^)]*\)/', $source, $matches, PREG_OFFSET_CAPTURE);

        $skipMethods = ['render', 'mount', 'boot', 'booted', 'hydrate', 'dehydrate',
                        'updating', 'updated', 'updatedFoo', '__construct'];

        foreach ($matches[1] as $i => $nameMatch) {
            $methodName = $nameMatch[0];
            $offset     = $matches[0][$i][1];

            if (in_array($methodName, $skipMethods)) {
                continue;
            }

            $body = $this->extractMethodBody($source, $offset);

            // Check if this action writes to the DB
            $writesToDb = preg_match('/(?:create|save|update|delete|insert)\s*\(/', $body);
            if (! $writesToDb) {
                continue;
            }

            $hasValidation = $hasRulesProperty
                || str_contains($body, '$this->validate(')
                || str_contains($body, '$this->validateOnly(')
                || str_contains($body, 'Validator::make');

            if (! $hasValidation) {
                $line = substr_count(substr($source, 0, $offset), "\n") + 1;
                $results[] = $this->result(
                    $filePath, $line,
                    "Livewire action \"{$methodName}\" writes to DB without a visible validation call.",
                    "public function {$methodName}()",
                    'Add $this->validate() at the top of the action, or define a protected $rules property, or use #[Validate] on properties (Livewire v3+).',
                );
            }
        }

        return $results;
    }

    // ── IDOR ──────────────────────────────────────────────────────────────────

    private function checkIdor(string $filePath, string $source): array
    {
        $results = [];
        $lines   = explode("\n", $source);

        foreach ($lines as $index => $line) {
            if (! preg_match('/(?:findOrFail|find)\s*\(\s*\$(?:this->|)[\w]+/', $line)) {
                continue;
            }

            $context = implode("\n", array_slice($lines, max(0, $index - 5), 15));

            $hasAuthCheck = str_contains($context, 'authorize(')
                || str_contains($context, 'Gate::')
                || str_contains($context, 'can(')
                || str_contains($context, 'cannot(')
                || str_contains($context, 'abort_unless')
                || str_contains($context, 'abort_if');

            if (! $hasAuthCheck) {
                $results[] = $this->result(
                    $filePath, $index + 1,
                    'Livewire component fetches a resource by ID without a visible authorization check.',
                    trim($line),
                    'Add $this->authorize(\'view\', $model), Gate::authorize(), or abort_unless($user->can(...)) before using the resource.',
                );
            }
        }

        return $results;
    }

    // ── Utilities ─────────────────────────────────────────────────────────────

    private function extractMethodBody(string $source, int $offset): string
    {
        $start = strpos($source, '{', $offset);
        if ($start === false) return '';

        $depth = 0;
        for ($i = $start, $len = strlen($source); $i < $len; $i++) {
            if ($source[$i] === '{') $depth++;
            elseif ($source[$i] === '}' && --$depth === 0) {
                return substr($source, $start, $i - $start + 1);
            }
        }

        return '';
    }
}
