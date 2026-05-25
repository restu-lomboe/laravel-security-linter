# Laravel Security Linter

A static analysis package for Laravel 11+ that scans your codebase for common security vulnerabilities **before they reach production**.

[![Tests](https://github.com/developerawam/laravel-security-linter/actions/workflows/tests.yml/badge.svg)](https://github.com/developerawam/laravel-security-linter/actions)
[![Latest Version](https://img.shields.io/packagist/v/developerawam/laravel-security-linter)](https://packagist.org/packages/developerawam/laravel-security-linter)
[![PHP Version](https://img.shields.io/badge/php-%5E8.2-blue)](https://php.net)
[![Laravel Version](https://img.shields.io/badge/laravel-%5E11.0+-red)](https://laravel.com)

---

## 📋 Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Security Rules](#security-rules)
- [Usage](#usage)
    - [Terminal Scanning](#terminal-scanning)
    - [Web Report UI](#web-report-ui)
    - [Output Formats](#output-formats)
- [Configuration](#configuration)
- [Advanced](#advanced)
- [CI/CD Integration](#cicd-integration)
- [Troubleshooting](#troubleshooting)

---

## Features

| Rule                  | Severity    | Description                                                                   |
| --------------------- | ----------- | ----------------------------------------------------------------------------- |
| `mass-assignment`     | 🔴 Critical | Models missing `$fillable`/`$guarded`, or controllers using `$request->all()` |
| `raw-sql-injection`   | 🔴 Critical | Raw queries built with string concatenation                                   |
| `exposed-credentials` | 🔴 Critical | Hardcoded API keys, passwords, tokens                                         |
| `missing-validation`  | 🟠 High     | Controller methods that never call `validate()`                               |
| `missing-csrf`        | 🟠 High     | Routes/middleware that bypass CSRF protection                                 |
| `idor`                | 🟠 High     | Resources fetched by ID without authorization check                           |
| `missing-rate-limit`  | 🟡 Medium   | Sensitive routes or expensive operations without throttling                   |
| `livewire-security`   | 🟠 High     | Livewire components: mass-assignment, missing validation, IDOR                |

---

## Requirements

- **PHP**: 8.2+
- **Laravel**: 11.x or 12.x
- **Composer**: 2.0+

---

## Installation

```bash
composer require --dev developerawam/laravel-security-linter
```

Publish the configuration file (optional but recommended):

```bash
php artisan vendor:publish --tag=security-linter-config
```

---

## Quick Start

Run your first security scan:

```bash
php artisan lint:security
```

This will:

1. ✅ Show a progress bar while scanning
2. 📊 Display a summary report with severity breakdown
3. 🔗 Provide a link to view detailed issues in the web UI

View the interactive report in your browser:

```
http://localhost:8000/security-linter/report
```

---

## Security Rules

## Security Rules

### 🔴 `mass-assignment` — Critical

Detects two common mass assignment vectors:

**1. Model missing `$fillable` or `$guarded`**

When an Eloquent model has neither property, all columns are mass-assignable — any input field can overwrite any column including `is_admin`, `role`, `balance`, etc.

```php
// ❌ Flagged — no protection defined
class User extends Model
{
    public function posts() { ... }
}

// ✅ Safe
class User extends Model
{
    protected $fillable = ['name', 'email'];
}
```

**2. `$request->all()` passed directly to `create()` / `update()` / `fill()`**

Even if `$fillable` is set on the model, passing unvalidated raw input skips your Form Request rules entirely.

```php
// ❌ Flagged
User::create($request->all());
$user->fill($request->all());

// ✅ Safe
User::create($request->validated());
$user->fill($request->only(['name', 'email']));
```

---

### 🔴 `raw-sql-injection` — Critical

Detects raw SQL queries constructed with string concatenation or `sprintf()` without parameterized bindings — the primary cause of SQL injection.

```php
// ❌ Flagged — string concatenation
DB::select("SELECT * FROM users WHERE id = " . $id);
DB::statement("DELETE FROM logs WHERE user_id = " . $request->id);

// ❌ Flagged — raw query builder methods with concat
$query->whereRaw("status = '" . $status . "'");
$query->selectRaw("COUNT(*) as total WHERE type = " . $type);

// ❌ Flagged — sprintf without bindings
DB::select(sprintf("SELECT * FROM %s WHERE id = %d", $table, $id));

// ✅ Safe — parameterized bindings
DB::select("SELECT * FROM users WHERE id = ?", [$id]);
$query->whereRaw("status = ?", [$status]);
```

---

### 🔴 `exposed-credentials` — Critical

Detects hardcoded secrets in PHP source files. Skips `.env` and `.env.example` files automatically.

The following patterns are flagged:

```php
// ❌ Hardcoded password / secret / token in assignment
$password   = "supersecret123";
$api_secret = "sk-live-abc123xyz";
$auth_token = "Bearer eyJhbGci...";

// ❌ AWS access key pattern
define('AWS_KEY', 'AKIAIOSFODNN7EXAMPLE');

// ❌ Private key embedded in source
$key = "-----BEGIN RSA PRIVATE KEY-----\nMIIE...";

// ❌ env() with a long hardcoded fallback (bypasses secret rotation)
$dsn = env('DATABASE_URL', 'mysql://root:password@localhost/mydb');

// ✅ Safe
$secret = env('APP_SECRET');
$key    = config('services.stripe.secret');
```

> Snippets in the report are partially redacted so secrets are not echoed back.

---

### 🟠 `missing-validation` — High

Detects controller methods that accept an `Illuminate\Http\Request` but never call any validation method. Applies only to files with `Controller` in the name.

```php
// ❌ Flagged — no validation anywhere in method body
public function store(Request $request)
{
    Post::create([
        'title' => $request->title,
        'body'  => $request->body,
    ]);
}

// ✅ Safe — using validate()
public function store(Request $request)
{
    $data = $request->validate([
        'title' => 'required|string|max:255',
        'body'  => 'required|string',
    ]);
    Post::create($data);
}

// ✅ Safe — using a FormRequest (type-hinted, not Illuminate\Http\Request)
public function store(StorePostRequest $request)
{
    Post::create($request->validated());
}
```

---

### 🟠 `missing-csrf` — High

Detects routes and middleware that explicitly bypass CSRF verification.

```php
// ❌ Flagged — route disables CSRF
Route::post('/submit', [FormController::class, 'submit'])
    ->withoutMiddleware('csrf');

// ❌ Flagged — VerifyCsrfToken $except contains wildcard
class VerifyCsrfToken extends Middleware
{
    protected $except = ['*']; // disables CSRF for ALL routes
}

// ⚠️ Warning — $except is non-empty (review recommended)
class VerifyCsrfToken extends Middleware
{
    protected $except = [
        'stripe/webhook', // intentional — but flagged for review
    ];
}

// ✅ Safe
class VerifyCsrfToken extends Middleware
{
    protected $except = [];
}
```

---

### 🟠 `idor` — High

Detects Insecure Direct Object Reference: resources fetched by a raw ID without any visible authorization check nearby (within ±5 lines). Applies only to Controller files.

```php
// ❌ Flagged — no authorization check
public function show($id)
{
    $invoice = Invoice::findOrFail($id);
    return response()->json($invoice); // any user can access any invoice
}

// ✅ Safe — using authorize()
public function show($id)
{
    $invoice = Invoice::findOrFail($id);
    $this->authorize('view', $invoice);
    return response()->json($invoice);
}

// ✅ Safe — using Gate
public function show($id)
{
    $invoice = Invoice::findOrFail($id);
    Gate::authorize('view', $invoice);
    return response()->json($invoice);
}

// ✅ Safe — using can()
public function show(Invoice $invoice)
{
    abort_unless(auth()->user()->can('view', $invoice), 403);
    return response()->json($invoice);
}
```

---

### 🟡 `missing-rate-limit` — Medium

Detects two scenarios where missing rate limiting exposes the app to abuse or DDoS.

**1. Sensitive routes without `throttle` middleware**

Route names or URIs containing any of these keywords are checked:
`login`, `register`, `password`, `auth`, `verify`, `otp`, `2fa`, `reset`, `export`, `download`, `report`, `bulk`, `import`

```php
// ❌ Flagged
Route::post('/login', [AuthController::class, 'login']);
Route::get('/export/users', [ExportController::class, 'users']);

// ✅ Safe
Route::post('/login', [AuthController::class, 'login'])
    ->middleware('throttle:10,1');

Route::get('/export/users', [ExportController::class, 'users'])
    ->middleware('throttle:5,1');
```

**2. Expensive operations in controllers without a rate-limit guard**

The following calls are checked for a nearby `RateLimiter::attempt()` or `tooManyAttempts()` guard:

```php
// ❌ Flagged — mail with no throttle guard
public function sendInvoice(Request $request)
{
    Mail::send(new InvoiceMail($request->email));
}

// ❌ Flagged — notification with no throttle guard
Notification::send($users, new WeeklyReport());

// ❌ Flagged — file upload with no throttle guard
Storage::put('uploads/'.$file->hashName(), $file);

// ✅ Safe
public function sendInvoice(Request $request)
{
    $executed = RateLimiter::attempt(
        'send-invoice:'.$request->user()->id,
        $perMinute = 3,
        fn() => Mail::send(new InvoiceMail($request->email))
    );

    abort_unless($executed, 429, 'Too many requests.');
}
```

### 🟠 `livewire-security` — High

Only for files in `app/Livewire` (or `app/Http/Livewire` for Livewire v2).  
Runs 3 checks within one rule:

**1. Mass Assignment via component property**

Livewire components with public properties should define which properties can be mass-assigned:

```php
// ❌ Flagged — component properties can be mass-assigned without protection
class EditUserModal extends Component
{
    public $name;
    public $email;
    public $is_admin; // dangerous!
}

// ✅ Safe — explicitly define protected properties
class EditUserModal extends Component
{
    #[Locked]
    public $user_id;

    public $name = '';
    public $email = '';
    // is_admin is not exposed, protected from mass-assignment
}
```

**2. Missing Validation in Livewire Actions**

Livewire component actions should validate user input:

```php
// ❌ Flagged — no validation in action
class CreatePost extends Component
{
    public $title = '';
    public $body = '';

    public function save()
    {
        Post::create([
            'title' => $this->title,
            'body'  => $this->body,
        ]);
    }
}

// ✅ Safe — validates input before saving
class CreatePost extends Component
{
    public $title = '';
    public $body = '';

    public function save()
    {
        $this->validate([
            'title' => 'required|string|max:255',
            'body'  => 'required|string',
        ]);

        Post::create($this->only(['title', 'body']));
    }
}
```

**3. Insecure Direct Object Reference (IDOR) in Livewire**

Livewire actions that fetch records should authorize access:

```php
// ❌ Flagged — no authorization check
class ViewInvoice extends Component
{
    public function mount($invoiceId)
    {
        $this->invoice = Invoice::findOrFail($invoiceId);
    }
}

// ✅ Safe — authorizes before fetching
class ViewInvoice extends Component
{
    public function mount($invoiceId)
    {
        $invoice = Invoice::findOrFail($invoiceId);
        $this->authorize('view', $invoice);
        $this->invoice = $invoice;
    }
}
```

---

## Requirements

- PHP 8.2+
- Laravel 11.x or 12.x

---

## Installation

```bash
composer require --dev developerawam/laravel-security-linter
```

Publish the config file (optional but recommended):

```bash
php artisan vendor:publish --tag=security-linter-config
```

---

## Usage

### Terminal Scanning

#### Basic Scanning

Run the security linter with automatic progress tracking and summary report:

```bash
php artisan lint:security
```

**Output:**

```
Running Laravel Security Linter…

███████████████████████ 100%
Generating report…

┌──────────────────────────────────┐
│ Security Scan Report             │
├──────────────────────────────────┤
│ 🔴 Critical      │ 2             │
│ 🟠 High          │ 79            │
│ 🟡 Medium        │ 5             │
│ 🔵 Low           │ 0             │
│ 🟢 Info          │ 0             │
│ ═══════════════════════════════ │
│ Total           │ 86            │
└──────────────────────────────────┘

Files scanned: 45
Scan completed at 2025-05-25 14:32:15 UTC

📊 VIEW INTERACTIVE REPORT
Open in your browser:
  http://localhost:8000/security-linter/report
```

#### Command Options

```bash
# Scan specific paths only
php artisan lint:security --path=app/Http --path=routes

# Filter by minimum severity (critical, high, medium, low, info)
php artisan lint:security --severity=high

# Export to JSON (for CI/CD pipelines)
php artisan lint:security --format=json --output=storage/logs/security.json

# Export to HTML (standalone report)
php artisan lint:security --format=html --output=storage/logs/security.html

# Fail CI pipeline if critical issues found
php artisan lint:security --fail-on-critical

# Combine options
php artisan lint:security --path=app \
  --severity=high \
  --format=json \
  --output=report.json \
  --fail-on-critical
```

### Web Report UI

#### Accessing the Dashboard

After running a scan, open the interactive web dashboard:

```
http://localhost:8000/security-linter/report
```

#### Features

**Summary Statistics**

- 📊 Severity breakdown with color-coded badges
- 🔢 Total issues and files scanned
- ⏱️ Scan timestamp

**Issue List**

- 🔍 **Real-time search** - Filter by file, rule, or message
- 🔀 **Sort options** - By severity, file, rule, or line number
- 📄 **Expandable details** - View code snippets and suggestions
- 🎨 **Dark theme** - GitHub-inspired design

**Pagination**

- 📊 Default **10 issues per page**
- 🎛️ **Per-page selector** - Choose 5, 10, 25, 50, or 100 items
- ⏭️ **Page navigation** - Jump between results efficiently
- 📈 Shows total count and current range

**Severity Distribution**

- 📊 Visual bar chart of severity distribution
- 📌 Percentage breakdown per severity level
- 🎯 Click severity badges to filter results

#### Customizing the Route

Change the default route prefix in your config:

```php
// config/security-linter.php
'route' => [
    'prefix' => 'admin/security', // Custom route prefix
],
```

Now access the report at: `http://localhost:8000/admin/security/report`

### Output Formats

#### Terminal Format (Default)

Human-readable colored output with issue details:

- ✅ Best for: Local development, quick checks
- Features: Color-coded, expandable, links to web UI

#### JSON Format

Structured output perfect for automation:

```bash
php artisan lint:security --format=json --output=report.json
```

**Output structure:**

```json
{
    "generated_at": "2025-05-25 14:32:15 UTC",
    "total": 86,
    "scanned_files": 45,
    "summary": {
        "critical": 2,
        "high": 79,
        "medium": 5,
        "low": 0,
        "info": 0
    },
    "issues": [
        {
            "file": "app/Http/Controllers/UserController.php",
            "line": 42,
            "severity": "high",
            "rule": "idor",
            "message": "Resource fetched by ID without authorization check",
            "snippet": "$user = User::find($id);",
            "suggestion": "Add $this->authorize('view', $user) before returning"
        }
    ]
}
```

#### HTML Format

Interactive standalone report (no web server needed):

```bash
php artisan lint:security --format=html --output=security-report.html
```

Features:

- 📄 Standalone HTML file (no server required)
- 🔍 Search and filter
- 📊 Severity charts
- 🌙 Dark theme
- 💾 Can be archived or emailed

---

## Configuration

### Publishing Config

```bash
php artisan vendor:publish --tag=security-linter-config
```

Creates `config/security-linter.php`:

```php
return [
    // Minimum severity to report (info, low, medium, high, critical)
    'min_severity' => env('SECURITY_LINTER_MIN_SEVERITY', 'info'),

    // Directories to scan
    'scan_paths' => [
        app_path(),
        base_path('routes'),
    ],

    // Directories to exclude from scanning
    'exclude_paths' => [
        'vendor',
        'node_modules',
        'bootstrap/cache',
        'storage',
    ],

    // Individual rule configuration
    'rules' => [
        'mass-assignment'     => ['enabled' => true],
        'raw-sql-injection'   => ['enabled' => true],
        'exposed-credentials' => ['enabled' => true],
        'missing-validation'  => ['enabled' => true],
        'missing-csrf'        => ['enabled' => true],
        'idor'                => ['enabled' => true],
        'missing-rate-limit'  => ['enabled' => true],
        'livewire-security'   => ['enabled' => true],
    ],

    // Web report UI settings
    'route' => [
        'prefix' => 'security-linter',
        'middleware' => ['web'], // Add custom middleware
    ],

    // Access control (optional gate callback)
    'access' => [
        'enabled' => false,
        'gate'    => 'viewSecurityLinter', // Optional: your custom gate
    ],
];
```

### Common Configurations

**Only scan app directory:**

```php
'scan_paths' => [app_path()],
```

**Disable a specific rule:**

```php
'rules' => [
    'idor' => ['enabled' => false],
],
```

**Show only high and critical issues:**

```php
'min_severity' => 'high',
```

**Add authentication middleware to report UI:**

```php
'route' => [
    'middleware' => ['web', 'auth'],
],
```

---

## Advanced

### Custom Analyzers

Create your own security analyzer by implementing `AnalyzerInterface`:

```php
namespace App\Security\Analyzers;

use Developerawam\SecurityLinter\Analyzers\Contracts\AnalyzerInterface;
use Developerawam\SecurityLinter\Support\ScanResult;

class CustomAnalyzer implements AnalyzerInterface
{
    public function rule(): string
    {
        return 'custom-rule';
    }

    public function name(): string
    {
        return 'Custom Security Rule';
    }

    public function severity(): string
    {
        return 'high'; // critical, high, medium, low, info
    }

    public function analyze(string $filePath, string $source): array
    {
        $results = [];

        // Your analysis logic here
        if (preg_match('/dangerous_pattern/', $source)) {
            $results[] = new ScanResult(
                file: $filePath,
                line: 42,
                message: 'Found dangerous pattern',
                snippet: 'code snippet here',
                suggestion: 'Fix this by doing...'
            );
        }

        return $results;
    }
}
```

Register in `AppServiceProvider`:

```php
public function boot(): void
{
    $this->app->make(\Developerawam\SecurityLinter\SecurityLinter::class)
        ->registerAnalyzer(new CustomAnalyzer());
}
```

### Run in Tests

Add to your test suite to fail builds on security issues:

```php
// tests/Pest.php
beforeAll(function () {
    Artisan::call('lint:security', [
        '--fail-on-critical' => true,
    ]);
});
```

Or in PHPUnit:

```php
class SecurityTest extends TestCase
{
    public function test_security_scan()
    {
        $exitCode = Artisan::call('lint:security', [
            '--fail-on-critical' => true,
        ]);

        $this->assertEquals(0, $exitCode);
    }
}
```

---

## CI/CD Integration

### GitHub Actions

Add to `.github/workflows/security.yml`:

```yaml
name: Security Scan

on: [push, pull_request]

jobs:
    security:
        runs-on: ubuntu-latest
        steps:
            - uses: actions/checkout@v4

            - name: Setup PHP
              uses: shivammathur/setup-php@v2
              with:
                  php-version: "8.2"

            - name: Install dependencies
              run: composer install --prefer-dist

            - name: Run security scan
              run: php artisan lint:security --fail-on-critical --format=json --output=security-report.json

            - name: Upload report
              if: always()
              uses: actions/upload-artifact@v4
              with:
                  name: security-report
                  path: security-report.json
```

### GitLab CI

Add to `.gitlab-ci.yml`:

```yaml
security_scan:
    stage: test
    script:
        - php artisan lint:security --fail-on-critical --format=json --output=security-report.json
    artifacts:
        reports:
            sast: security-report.json
        when: always
```

### Jenkins

In your Jenkinsfile:

```groovy
stage('Security Scan') {
    steps {
        sh 'php artisan lint:security --fail-on-critical --format=json --output=security-report.json'
        junit 'security-report.json'
    }
}
```

---

## Troubleshooting

### Report shows fewer issues than expected

**Cause:** Different analyzers between CLI and web UI  
**Solution:** Ensure all analyzers are registered in both `SecurityLintCommand` and `ReportController`

### Route `/security-linter/report` returns 404

**Cause:** Routes not loaded or middleware blocking  
**Solution:**

```bash
php artisan route:list | grep security-linter
php artisan vendor:publish --tag=security-linter-config
```

### High memory usage during scan

**Solution:** Scan specific paths instead of all files:

```bash
php artisan lint:security --path=app/Http --path=app/Models
```

### CSRF token errors on report page

**Cause:** Missing web middleware  
**Solution:** Ensure `'middleware' => ['web']` in config

### Issues not appearing in JSON export

**Cause:** Min severity filter is set too high  
**Solution:**

```bash
php artisan lint:security --severity=info --format=json
```

---

## Performance Tips

### Speed Up Scans

**Scan only changed directories:**

```bash
php artisan lint:security --path=app/Http/Controllers
```

**Exclude heavy directories:**

```php
// config/security-linter.php
'exclude_paths' => [
    'vendor',
    'node_modules',
    'storage',
    'bootstrap/cache',
],
```

**Run during off-peak times** - Use cron jobs for scheduled scans instead of on every commit

### Memory Management

For large projects, split scans by directory:

```bash
php artisan lint:security --path=app/Models && \
php artisan lint:security --path=app/Http && \
php artisan lint:security --path=routes
```

---

## Best Practices

✅ **Do:**

- Run security scans as part of your CI/CD pipeline
- Include scan results in code reviews
- Fix critical issues immediately
- Enable all rules during development
- Disable rules only with team consensus

❌ **Don't:**

- Ignore security warnings without review
- Disable the package in production
- Commit hardcoded secrets (use `.env` instead)
- Skip authorization checks in controllers/Livewire
- Use `$request->all()` without validation

---

## Support & Contributing

Found a bug or have a feature request?

- **Issues:** [GitHub Issues](https://github.com/developerawam/laravel-security-linter/issues)
- **Discussions:** [GitHub Discussions](https://github.com/developerawam/laravel-security-linter/discussions)
- **Email:** info@developerawam.com

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before submitting PRs.

---

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for version history and breaking changes.

---

## License

This package is open-source software licensed under the [MIT license](LICENSE).

---

## Credits

Built with ❤️ by [developerawam](https://github.com/developerawam)

Inspired by tools like SonarQube, Psalm, and Laravel's built-in validation.
