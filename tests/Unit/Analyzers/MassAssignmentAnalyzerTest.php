<?php

use Developerawam\SecurityLinter\Analyzers\MassAssignmentAnalyzer;
use Developerawam\SecurityLinter\Tests\TestCase;

uses(TestCase::class);

it('detects a model missing $fillable and $guarded', function () {
    $source = <<<'PHP'
    <?php
    class Post extends Model
    {
        public function user() { return $this->belongsTo(User::class); }
    }
    PHP;

    $path    = $this->tempFile($source);
    $results = (new MassAssignmentAnalyzer())->analyze($path, $source);

    expect($results)->toHaveCount(1)
        ->and($results[0]->rule)->toBe('mass-assignment')
        ->and($results[0]->severity)->toBe('critical');
});

it('passes when model has $fillable', function () {
    $source = <<<'PHP'
    <?php
    class Post extends Model
    {
        protected $fillable = ['title', 'body'];
    }
    PHP;

    $path    = $this->tempFile($source);
    $results = (new MassAssignmentAnalyzer())->analyze($path, $source);

    expect($results)->toBeEmpty();
});

it('detects $request->all() passed to create()', function () {
    $source = <<<'PHP'
    <?php
    class PostController extends Controller
    {
        public function store(Request $request)
        {
            Post::create($request->all());
        }
    }
    PHP;

    $path    = $this->tempFile($source);
    $results = (new MassAssignmentAnalyzer())->analyze($path, $source);

    expect($results)->not->toBeEmpty()
        ->and($results[0]->suggestion)->toContain('validated()');
});
