<?php

namespace Developerawam\SecurityLinter\Analyzers;

use Developerawam\SecurityLinter\Support\ScanResult;

/**
 * Detects Eloquent models missing $fillable/$guarded
 * or controllers using Request::all() / $request->all() directly in create/update.
 */
class MassAssignmentAnalyzer extends AbstractAnalyzer
{
    public function rule(): string { return 'mass-assignment'; }
    public function name(): string { return 'Mass Assignment Vulnerability'; }
    public function severity(): string { return 'critical'; }

    public function analyze(string $filePath, string $source): array
    {
        $results = [];

        // Model extends Illuminate\Database\Eloquent\Model but has no $fillable or $guarded
        if (
            str_contains($source, 'extends Model')
            && ! str_contains($source, '$fillable')
            && ! str_contains($source, '$guarded')
        ) {
            $line = $this->findLineNumber($source, 'extends Model');
            $results[] = $this->result(
                $filePath, $line,
                'Model has no $fillable or $guarded property — all columns are mass-assignable.',
                'class MyModel extends Model',
                'Add protected $fillable = [...] or protected $guarded = [\'id\'] to your model.',
            );
        }

        // Direct create/update with Request::all() or $request->all()
        foreach ($this->matchLines($source, '/(?:create|update|fill)\(\s*\$request->all\(\)/') as $hit) {
            $results[] = $this->result(
                $filePath, $hit['line'],
                'Passing $request->all() directly to create/update/fill exposes unvalidated input.',
                $hit['full_line'],
                'Use $request->validated() or $request->only([...]) instead.',
            );
        }

        return $results;
    }

    private function findLineNumber(string $source, string $needle): int
    {
        foreach (explode("\n", $source) as $i => $line) {
            if (str_contains($line, $needle)) {
                return $i + 1;
            }
        }

        return 1;
    }
}
