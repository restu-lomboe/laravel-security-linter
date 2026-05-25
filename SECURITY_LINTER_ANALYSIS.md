# Laravel Security Linter - Comprehensive Analysis

## Package Overview

**Package:** `developerawam/laravel-security-linter`  
**Type:** Static analysis security linter for Laravel 11+ applications  
**PHP Requirement:** ^8.2  
**Laravel Support:** ^11.0 | ^12.0

A comprehensive security scanning package that detects common vulnerabilities and security anti-patterns in Laravel applications **before deployment** to production.

---

## 1. Security Rules & Analyzers

### Available Analyzers (8 total)

#### 1.1 **Mass Assignment Vulnerability**

**Analyzer Class:** `MassAssignmentAnalyzer`  
**Rule ID:** `mass-assignment`  
**Severity:** 🔴 **CRITICAL**

**What it detects:**

- Eloquent models missing `$fillable` or `$guarded` properties → all columns become mass-assignable
- Controllers directly passing `$request->all()` to `create()`, `update()`, or `fill()` methods

**Vulnerable Patterns:**

```php
// ❌ Model with no protection
class User extends Model { }

// ❌ Unvalidated input passed directly
User::create($request->all());
$user->fill($request->all());
$user->update($request->all());
```

**Safe Patterns:**

```php
// ✅ Model with $fillable
class User extends Model {
    protected $fillable = ['name', 'email'];
}

// ✅ Using validated input
User::create($request->validated());
$user->fill($request->only(['name', 'email']));
```

---

#### 1.2 **Raw SQL Injection**

**Analyzer Class:** `RawSqlAnalyzer`  
**Rule ID:** `raw-sql-injection`  
**Severity:** 🔴 **CRITICAL**

**What it detects:**

- Raw SQL queries built with string concatenation (no parameterized bindings)
- Unsafe raw query builder methods with concatenation (`whereRaw`, `selectRaw`, `orderByRaw`, `groupByRaw`, `havingRaw`)
- `sprintf()` used with `DB::` methods without bindings

**Vulnerable Patterns:**

```php
// ❌ String concatenation
DB::select("SELECT * FROM users WHERE id = " . $id);
DB::statement("DELETE FROM logs WHERE user_id = " . $request->id);

// ❌ Raw query methods with concatenation
$query->whereRaw("status = '" . $status . "'");
$query->selectRaw("COUNT(*) as total WHERE type = " . $type);

// ❌ sprintf without bindings
DB::select(sprintf("SELECT * FROM %s WHERE id = %d", $table, $id));
```

**Safe Patterns:**

```php
// ✅ Parameterized bindings
DB::select("SELECT * FROM users WHERE id = ?", [$id]);
$query->whereRaw("status = ?", [$status]);
$query->selectRaw("COUNT(*) as total WHERE type = ?", [$type]);
```

---

#### 1.3 **Exposed Credentials / Hardcoded Secrets**

**Analyzer Class:** `ExposedCredentialsAnalyzer`  
**Rule ID:** `exposed-credentials`  
**Severity:** 🔴 **CRITICAL**

**What it detects:**

- Hardcoded passwords, API keys, tokens in PHP source files
- AWS keys (AKIA pattern)
- Bearer tokens / JWT tokens
- Private cryptographic keys (RSA, EC)
- `env()` fallback values with hardcoded strings

**Vulnerable Patterns:**

```php
// ❌ Hardcoded secrets
$password = "supersecret123";
$api_secret = "sk-live-abc123xyz";
$auth_token = "Bearer eyJhbGci...";

// ❌ AWS keys
$aws_key = "AKIA1234567890ABCDEF";

// ❌ env() with hardcoded fallback
$token = env('API_TOKEN', 'hardcoded_secret_here');
```

**Safe Patterns:**

```php
// ✅ Use environment variables
$password = env('DB_PASSWORD');
$api_secret = config('services.api.secret');
$auth_token = env('AUTH_TOKEN');
```

**Exclusions:** Automatically skips `.env` and `.env.example` files

---

#### 1.4 **Missing Request Validation**

**Analyzer Class:** `MissingValidationAnalyzer`  
**Rule ID:** `missing-validation`  
**Severity:** 🟠 **HIGH**

**What it detects:**

- Controller methods that accept a `Request` parameter but never call `validate()`, `validated()`, or use a Form Request
- Detects within method body (crude but sufficient static analysis)

**Vulnerable Patterns:**

```php
// ❌ Missing validation
public function store(Request $request) {
    $user = User::create($request->all());
}

public function update(Request $request, $id) {
    $model->update($request->all());
}
```

**Safe Patterns:**

```php
// ✅ Inline validation
public function store(Request $request) {
    $request->validate([
        'name' => 'required|string',
    ]);
}

// ✅ Using validated input
public function store(StoreUserRequest $request) {
    User::create($request->validated());
}

// ✅ Manual validation
public function store(Request $request) {
    Validator::make($request->all(), [...])->validate();
}
```

**Scope:** Only checks files with "Controller" in the filename

---

#### 1.5 **Missing CSRF Protection**

**Analyzer Class:** `MissingCsrfAnalyzer`  
**Rule ID:** `missing-csrf`  
**Severity:** 🟠 **HIGH**

**What it detects:**

- Routes explicitly disabling CSRF via `withoutMiddleware('csrf')`
- `VerifyCsrfToken` `$except` array containing wildcards (`"*"`) that bypass ALL routes
- Routes in `$except` array (flags for review)

**Vulnerable Patterns:**

```php
// ❌ Disabling CSRF per-route
Route::post('/webhook', action)->withoutMiddleware('csrf');

// ❌ Wildcard in CSRF exceptions (ALL routes bypass!)
protected $except = ['*'];

// ❌ Multiple routes exempted
protected $except = ['/api/*', '/webhook/*'];
```

**Safe Patterns:**

```php
// ✅ Only exempt specific webhook endpoints
protected $except = [
    '/webhook/stripe',
    '/webhook/github',
];

// ✅ Or: use per-route middleware control in Laravel 11+
Route::middleware([])->post('/webhook', action); // Explicit empty middleware
```

---

#### 1.6 **Insecure Direct Object Reference (IDOR)**

**Analyzer Class:** `IdorAnalyzer`  
**Rule ID:** `idor`  
**Severity:** 🟠 **HIGH**

**What it detects:**

- Resources fetched by ID using `findOrFail()` or `find()` without visible authorization checks
- Missing `authorize()`, `Gate::check()`, `can()`, `policy()` calls
- Looks for auth checks within ±10 lines of the resource lookup

**Vulnerable Patterns:**

```php
// ❌ No authorization check
public function show($id) {
    $post = Post::findOrFail($id);
    return $post;
}

// ❌ Accessing resource in update without checking ownership
public function update(Request $request, $id) {
    $post = Post::findOrFail($id);
    $post->update($request->validated());
}
```

**Safe Patterns:**

```php
// ✅ Using authorize()
public function show($id) {
    $post = Post::findOrFail($id);
    $this->authorize('view', $post);
    return $post;
}

// ✅ Using Gate
public function show($id) {
    $post = Post::findOrFail($id);
    Gate::authorize('view-post', $post);
    return $post;
}

// ✅ Using can()
public function show($id) {
    $post = Post::findOrFail($id);
    abort_unless(auth()->user()->can('view', $post), 403);
    return $post;
}
```

**Scope:** Only checks files with "Controller" in the filename

---

#### 1.7 **Missing Rate Limiting (DDoS Exposure)**

**Analyzer Class:** `DdosProtectionAnalyzer`  
**Rule ID:** `missing-rate-limit`  
**Severity:** 🟡 **MEDIUM**

**What it detects:**

- Sensitive routes (auth, login, register, password reset, OTP, 2FA, export, import, bulk operations) without rate limiting
- Expensive operations (Mail, Notifications, Storage) without rate-limit guards in controllers
- Missing `throttle` middleware or `RateLimiter` configuration

**Sensitive Route Patterns Checked:**

- Routes containing: `login`, `register`, `password`, `auth`, `verify`, `otp`, `2fa`, `reset`
- Routes containing: `export`, `download`, `report`, `bulk`, `import`

**Vulnerable Patterns:**

```php
// ❌ Sensitive route without throttle
Route::post('/login', [LoginController::class, 'store']);
Route::post('/password-reset', [ResetController::class, 'reset']);

// ❌ Expensive operation without rate-limit
public function sendBulkEmail(Request $request) {
    Mail::send(...);  // No guard
}

public function generateReport(Request $request) {
    Notification::sendNow(...);  // No guard
}
```

**Safe Patterns:**

```php
// ✅ With throttle middleware
Route::post('/login', [LoginController::class, 'store'])
    ->middleware('throttle:10,1');  // 10 attempts per minute

// ✅ With RateLimiter
RateLimiter::for('bulk-email', function (Request $request) {
    return Limit::perMinute(5)->by($request->user()->id);
});

public function sendBulkEmail(Request $request) {
    if (RateLimiter::tooManyAttempts('bulk-email', 5)) {
        throw new TooManyRequestsException();
    }
    Mail::send(...);
    RateLimiter::hit('bulk-email');
}
```

**Scope:** Checks route files and controllers for expensive operations

---

#### 1.8 **Livewire Component Security**

**Analyzer Class:** `LivewireAnalyzer`  
**Rule ID:** `livewire-security`  
**Severity:** 🟠 **HIGH**

**What it detects:**

- Livewire components with mass-assignment issues (passing properties directly to create/update without validation)
- Livewire actions writing to DB without visible validation (`$this->validate()`, `#[Validate]`, `$rules` property)
- IDOR in Livewire components (fetching resources by ID without authorization checks)

**Supports:** Livewire v2, v3, and future versions (detects both `app/Livewire` and `app/Http/Livewire` paths)

**Vulnerable Patterns:**

```php
// ❌ Mass-assignment in Livewire v3 without validation
class EditUser extends Component {
    public string $name;

    public function save() {
        User::create($this->name);  // Not validated
    }
}

// ❌ Missing validation on action writing to DB
class CreatePost extends Component {
    public string $title;
    public string $body;

    public function store() {
        Post::create([
            'title' => $this->title,
            'body' => $this->body,
        ]);  // No validation
    }
}

// ❌ IDOR in Livewire
class EditPost extends Component {
    public Post $post;

    public function mount($id) {
        $this->post = Post::findOrFail($id);  // No auth check
    }
}
```

**Safe Patterns:**

```php
// ✅ Livewire v3 with #[Validate] attribute
class EditUser extends Component {
    #[Validate('required|string')]
    public string $name;

    public function save() {
        User::create($this->validated());
    }
}

// ✅ Livewire v2/v3 with $rules
class CreatePost extends Component {
    public string $title;
    public string $body;

    protected $rules = [
        'title' => 'required|string',
        'body' => 'required|string',
    ];

    public function store() {
        $this->validate();
        Post::create($this->validated());
    }
}

// ✅ IDOR protection
class EditPost extends Component {
    public Post $post;

    public function mount($id) {
        $this->post = Post::findOrFail($id);
        $this->authorize('edit', $this->post);
    }
}
```

---

## 2. Reporter Classes (Output Formats)

### 2.1 **Terminal Reporter**

**Class:** `TerminalReporter`  
**Usage:** Default CLI output

**Output Features:**

- Color-coded severity badges (red=critical, yellow=high, cyan=medium, blue=low)
- File-grouped issue list
- Line numbers for each finding
- Code snippets in gray
- Suggestions in cyan

**Example Output:**

```
  app/Http/Controllers/UserController.php
  [CRITICAL] Line 15: Passing $request->all() directly to create/update/fill exposes unvalidated input.
    $user->create($request->all());
    → Use $request->validated() or $request->only([...]) instead.
```

---

### 2.2 **JSON Reporter**

**Class:** `JsonReporter`  
**Usage:** CI/CD integration, programmatic parsing

**Output Structure:**

```json
{
    "generated_at": "2024-05-25T10:30:00+00:00",
    "total": 5,
    "summary": {
        "critical": 2,
        "high": 1,
        "medium": 2,
        "low": 0,
        "info": 0
    },
    "issues": [
        {
            "rule": "mass-assignment",
            "severity": "critical",
            "file": "/path/to/Model.php",
            "line": 10,
            "message": "Model has no $fillable or $guarded property",
            "snippet": "class User extends Model",
            "suggestion": "Add protected $fillable = [...] property"
        }
    ]
}
```

**Features:**

- ISO 8601 timestamp
- Severity summary
- Exportable to file (`--output` option)

---

### 2.3 **HTML Reporter**

**Class:** `HtmlReporter`  
**Usage:** Web-based viewing, standalone reports

**Output Features:**

- **Interactive Dashboard:**
    - Summary statistics cards (critical, high, medium, low, info counts)
    - Severity distribution progress bar
    - Real-time search filtering
    - Sorting by severity, file, rule, or line number
    - Issue detail expansion/collapse

- **Styling:**
    - Dark theme (GitHub-like colors)
    - Responsive grid layout
    - Scanline animation overlay
    - Custom scrollbar
    - Font: Geist Mono (terminal aesthetic)

- **Dual Rendering:**
    - **Blade Render:** When Laravel app is fully booted (uses package views)
    - **Standalone Fallback:** Self-contained HTML with CDN assets (Tailwind CSS 4, Alpine.js 3)
    - Works offline when exported as file

**Technologies Used:**

- Tailwind CSS 4 (CDN)
- Alpine.js 3 (interactive state management)
- Geist Mono font (terminal typography)

---

## 3. Console Command

### **Security Lint Command**

**Artisan Command:** `php artisan lint:security`

**Full Signature:**

```bash
php artisan lint:security
  {--path=* : Specific paths to scan (defaults to config)}
  {--format=terminal : Output format: terminal | json | html}
  {--output= : File path for json/html output}
  {--severity= : Minimum severity to report: critical|high|medium|low|info}
  {--fail-on-critical : Exit with code 1 if any critical issues are found}
```

**Usage Examples:**

```bash
# Basic scan with terminal output
php artisan lint:security

# Scan specific paths
php artisan lint:security --path=app/Http --path=routes

# JSON output for CI/CD
php artisan lint:security --format=json --output=security-report.json

# HTML report
php artisan lint:security --format=html --output=security-report.html

# Filter by minimum severity
php artisan lint:security --severity=high

# Fail on critical (for CI/CD pipelines)
php artisan lint:security --fail-on-critical --format=json

# Combined: Custom paths + JSON output + strict checking
php artisan lint:security \
  --path=app \
  --path=routes \
  --format=json \
  --output=reports/security.json \
  --severity=medium \
  --fail-on-critical
```

**Command Behavior:**

- Automatically registers all enabled analyzers from config
- Displays progress bar with 3-step animation (Scanning → Analyzing → Generating report)
- Shows summary table with severity breakdown
- Displays file count
- For terminal format: shows link to interactive web report
- Exit code: 0 (success) or 1 (failure when `--fail-on-critical` and critical issues found)

---

## 4. Web UI Features

### **Route & Access**

**Route:** `/{prefix}/report` (configurable prefix, default: `security-linter`)  
**Example URL:** `http://localhost:8000/security-linter/report`

### **Access Control**

- Middleware: `SecurityLinterMiddleware`
- Default: Only accessible when `APP_ENV=local` or `APP_DEBUG=true`
- Customizable via `gate` callback in config
- Returns 403 Forbidden if not authorized

### **Interactive Dashboard Features**

1. **Header Section:**
    - Package branding ("S" logo)
    - App name and scan timestamp
    - Files scanned count
    - Filter status indicator

2. **Summary Statistics:**
    - 5 clickable severity cards (Critical, High, Medium, Low, Info)
    - Animated count-up animation on load
    - Click to toggle severity filter visibility
    - Visual opacity change for active/inactive filters

3. **Severity Distribution Bar:**
    - Stacked horizontal progress bar
    - Color-coded segments (one per severity)
    - Hover tooltip with percentage
    - Animated width expansion

4. **Search & Sort:**
    - Real-time search across file, rule, and message (200ms debounce)
    - Sort by: Severity (default), File, Rule, Line number
    - "Reset" button to clear all filters and searches

5. **Issues Table:**
    - Grid layout: `[Severity Badge | File/Message | Rule | Line]`
    - Left-side colored border (severity color)
    - Click row to expand details
    - Display: file path (shortened), message, line number
    - Expanded details: code snippet, suggestion (green text)
    - "No issues" empty state when filtered to zero

6. **Responsive Design:**
    - Mobile: 2-column stat cards
    - Tablet/Desktop: 5-column stat cards
    - Table adapts to viewport

---

## 5. Configuration Structure

**Config File:** `config/security-linter.php`

```php
return [
    // ─────────────────────────────────────────────────────────────
    // Scan Paths
    // ─────────────────────────────────────────────────────────────
    'scan_paths' => [
        app_path(),           // app/
        base_path('routes'),  // routes/
        app_path('Livewire'), // app/Livewire
    ],

    // ─────────────────────────────────────────────────────────────
    // Excluded Paths (for performance)
    // ─────────────────────────────────────────────────────────────
    'exclude_paths' => [
        'vendor',
        'storage',
        'bootstrap',
    ],

    // ─────────────────────────────────────────────────────────────
    // Minimum Severity Level (filter output)
    // Available: info | low | medium | high | critical
    // ─────────────────────────────────────────────────────────────
    'min_severity' => env('SECURITY_LINTER_MIN_SEVERITY', 'info'),

    // ─────────────────────────────────────────────────────────────
    // Individual Rule Configuration (enable/disable)
    // ─────────────────────────────────────────────────────────────
    'rules' => [
        'mass-assignment'     => ['enabled' => true],
        'raw-sql-injection'   => ['enabled' => true],
        'missing-validation'  => ['enabled' => true],
        'exposed-credentials' => ['enabled' => true],
        'missing-csrf'        => ['enabled' => true],
        'idor'                => ['enabled' => true],
        'missing-rate-limit'  => ['enabled' => true],
        'livewire-security'   => ['enabled' => true],
    ],

    // ─────────────────────────────────────────────────────────────
    // Web Report Route Configuration
    // ─────────────────────────────────────────────────────────────
    'route' => [
        // URL prefix (accessible at: /security-linter/report)
        'prefix' => env('SECURITY_LINTER_ROUTE_PREFIX', 'security-linter'),

        // Optional callable(Request): bool for custom access control
        // Return true to allow, false to deny (403)
        // Examples:
        //   'gate' => fn($req) => $req->user()?->isSuperAdmin(),
        //   'gate' => fn($req) => in_array($req->ip(), ['127.0.0.1']),
        'gate' => null,

        // Additional middleware to apply to report route
        'middleware' => [],
    ],

    // ─────────────────────────────────────────────────────────────
    // Livewire Integration
    // ─────────────────────────────────────────────────────────────
    'livewire' => [
        // Set to true if your app has Livewire installed (v2, v3, or v13+)
        'enabled' => env('SECURITY_LINTER_LIVEWIRE', false),
    ],

    // ─────────────────────────────────────────────────────────────
    // CI / Fail Threshold (for --fail-on-critical flag)
    // ─────────────────────────────────────────────────────────────
    'fail_on_severity' => env('SECURITY_LINTER_FAIL_ON', 'critical'),
];
```

### Environment Variables

```bash
# Minimum severity to report (info|low|medium|high|critical)
SECURITY_LINTER_MIN_SEVERITY=info

# Web route prefix
SECURITY_LINTER_ROUTE_PREFIX=security-linter

# Enable Livewire component scanning
SECURITY_LINTER_LIVEWIRE=false

# Severity threshold for CI/CD failures
SECURITY_LINTER_FAIL_ON=critical
```

---

## 6. Middleware & Security

### **SecurityLinterMiddleware**

**Location:** `src/Http/Middleware/SecurityLinterMiddleware.php`

**Purpose:** Protects the web report endpoint from unauthorized access

**Logic:**

1. Check if custom `gate` callback defined in config
    - If `gate` exists and is callable: execute it with Request
    - Return 403 Forbidden if gate returns false
2. Otherwise: default behavior
    - Allow if `APP_ENV=local` OR `APP_DEBUG=true`
    - Return 403 Forbidden otherwise

**Usage in Routes:**

```php
// Applied automatically to all security-linter routes
Route::middleware(SecurityLinterMiddleware::class)
    ->prefix(config('security-linter.route.prefix'))
    ->group(function () {
        Route::get('report', ReportController::class);
    });
```

### **Custom Access Control Examples**

```php
// Allow only superadmins
'gate' => fn($req) => $req->user()?->isSuperAdmin(),

// Allow only specific IPs
'gate' => fn($req) => in_array($req->ip(), ['127.0.0.1', '192.168.1.1']),

// Allow only in staging/local
'gate' => fn($req) => in_array(config('app.env'), ['local', 'staging']),

// Allow authenticated developers
'gate' => fn($req) => $req->user()?->hasRole('developer'),

// Allow with token
'gate' => fn($req) => $req->query('token') === config('security-linter.token'),
```

---

## 7. Support Classes

### **ScanResult** (Data Transfer Object)

**Location:** `src/Support/ScanResult.php`

**Properties (readonly):**

- `rule: string` — Rule identifier (e.g., "mass-assignment")
- `severity: string` — Severity level (critical|high|medium|low|info)
- `file: string` — File path where issue was found
- `line: int` — Line number
- `message: string` — Human-readable issue description
- `snippet: ?string` — Code snippet excerpt (optional)
- `suggestion: ?string` — Remediation suggestion (optional)

**Methods:**

```php
public function toArray(): array
// Converts to associative array for JSON/HTML export

public function severityColor(): string
// Returns terminal color name (red, yellow, cyan, blue, white)
```

---

## 8. Analyzer Base Class

### **AbstractAnalyzer**

**Location:** `src/Analyzers/AbstractAnalyzer.php`

**Purpose:** Base class for all analyzer implementations

**Key Methods:**

```php
// Build a ScanResult from analysis
protected function result(
    string $filePath,
    int $line,
    string $message,
    ?string $snippet = null,
    ?string $suggestion = null,
): ScanResult

// Scan source with regex pattern and return line-aware matches
protected function matchLines(string $source, string $pattern): array
// Returns: [['line' => int, 'match' => string, 'full_line' => string], ...]
```

**Interface (AnalyzerInterface):**

```php
public function rule(): string        // Unique rule ID
public function name(): string        // Human-readable name
public function severity(): string    // Severity level
public function analyze(string $filePath, string $source): array  // Analyze and return ScanResult[]
```

---

## 9. Core Classes

### **SecurityLinter** (Main Orchestrator)

**Location:** `src/SecurityLinter.php`

**Responsibilities:**

- Register analyzers
- Scan PHP files from configured paths
- Execute all enabled analyzers
- Collect and return results

**Key Methods:**

```php
public function registerAnalyzer(AnalyzerInterface $analyzer): static
// Register a new analyzer to be run during scan

public function scan(?array $paths = null): array
// Run all registered analyzers on PHP files
// Returns ScanResult[]

public function getConfig(): array
// Get configuration array
```

**Process:**

1. Collect all `.php` files from scan paths
2. Exclude configured paths (vendor, storage, bootstrap)
3. For each file:
    - Read source code
    - For each registered analyzer:
        - Check if rule is enabled in config
        - Run analyzer.analyze($file, $source)
        - Collect all ScanResult instances
4. Return flattened array of all results

---

### **SecurityLinterServiceProvider**

**Location:** `src/SecurityLinterServiceProvider.php`

**Registration Phase:**

- Merge configuration from `config/security-linter.php`
- Register SecurityLinter singleton

**Boot Phase:**

- Load views (namespace: `security-linter`)
- Register Blade components (namespace: `security-linter::`)
- Load routes (only in HTTP context or tests)
- Publish config and views (console only)
- Register Artisan commands
- Handle Livewire integration (dispatch event if enabled)

---

## 10. Special Features & Middleware

### **Blade Component Namespace**

```php
// Registered under: security-linter::
// Usage in views: <x-security-linter::component-name />
```

### **Blade Components Available**

Located in `resources/views/components/`:

- `empty-state.blade.php` — Empty state UI for no issues
- `severity-badge.blade.php` — Severity badge component
- `stat-card.blade.php` — Statistics card component

### **Views**

- `report.blade.php` — Main dashboard view
- `layouts/app.blade.php` — Base layout

### **Livewire Integration**

- Checks if Livewire is installed at runtime
- Dispatches `security-linter:livewire-boot` event for custom extensions
- Compatible with Livewire v2, v3, and future versions
- No components shipped by default (extensible via event listener)

---

## 11. Configuration Options Summary

| Option             | Type      | Default                              | Env Variable                   |
| ------------------ | --------- | ------------------------------------ | ------------------------------ |
| `scan_paths`       | array     | `[app_path(), routes, app/Livewire]` | —                              |
| `exclude_paths`    | array     | `[vendor, storage, bootstrap]`       | —                              |
| `min_severity`     | string    | `'info'`                             | `SECURITY_LINTER_MIN_SEVERITY` |
| `rules.*.enabled`  | bool      | `true`                               | —                              |
| `route.prefix`     | string    | `'security-linter'`                  | `SECURITY_LINTER_ROUTE_PREFIX` |
| `route.gate`       | ?callable | `null`                               | —                              |
| `route.middleware` | array     | `[]`                                 | —                              |
| `livewire.enabled` | bool      | `false`                              | `SECURITY_LINTER_LIVEWIRE`     |
| `fail_on_severity` | string    | `'critical'`                         | `SECURITY_LINTER_FAIL_ON`      |

---

## 12. Command Options Summary

| Option               | Type   | Default    | Description                                     |
| -------------------- | ------ | ---------- | ----------------------------------------------- |
| `--path`             | array  | config     | Specific paths to scan                          |
| `--format`           | string | `terminal` | Output: terminal, json, html                    |
| `--output`           | string | —          | File path for json/html reports                 |
| `--severity`         | string | config     | Min severity: critical, high, medium, low, info |
| `--fail-on-critical` | flag   | false      | Exit with code 1 if critical issues found       |

---

## 13. Severity Levels & Colors

| Level        | Value      | Terminal Color | Hex Color | Terminal Emoji |
| ------------ | ---------- | -------------- | --------- | -------------- |
| **Critical** | `critical` | red            | `#f85149` | 🔴             |
| **High**     | `high`     | yellow         | `#f0883e` | 🟠             |
| **Medium**   | `medium`   | cyan           | `#e3b341` | 🟡             |
| **Low**      | `low`      | blue           | `#58a6ff` | 🔵             |
| **Info**     | `info`     | white          | `#8b949e` | 🟢             |

---

## 14. File Detection & Scanning

**File Pattern:** Only scans `*.php` files

**Default Scan Paths:**

```
app/              (entire app directory)
routes/           (route definitions)
app/Livewire/     (Livewire components)
```

**Default Excluded Paths:**

```
vendor/           (composer dependencies)
storage/          (runtime storage)
bootstrap/        (bootstrap cache)
```

**Customizable:** Via `scan_paths` and `exclude_paths` config

---

## 15. Type System & Data Structures

**Severity Order (for sorting):**

```
critical (5) > high (4) > medium (3) > low (2) > info (1)
```

**Pattern Matching:**

- Uses regex with `preg_match()` and `preg_match_all()`
- Line-aware matching (tracks line numbers)
- Case-insensitive patterns where appropriate

---

## Summary Table

| Component            | Count | Purpose                               |
| -------------------- | ----- | ------------------------------------- |
| **Analyzers**        | 8     | Detect security vulnerabilities       |
| **Rules**            | 8     | Security rule definitions             |
| **Reporters**        | 3     | Output formats (Terminal, JSON, HTML) |
| **Commands**         | 1     | Artisan CLI command                   |
| **Routes**           | 1     | Web report route                      |
| **Middleware**       | 1     | Access control for web report         |
| **Config Options**   | 9     | Customization knobs                   |
| **Severity Levels**  | 5     | Critical → High → Medium → Low → Info |
| **Blade Components** | 3     | UI components for report              |
| **View Files**       | 2     | Main report + layout                  |

---

## Quick Reference: Usage

### Run Full Scan

```bash
php artisan lint:security
```

### Export to JSON (for CI/CD)

```bash
php artisan lint:security --format=json --output=report.json --fail-on-critical
```

### Export to HTML Report

```bash
php artisan lint:security --format=html --output=security-report.html
```

### View Web Dashboard

```
http://localhost:8000/security-linter/report
```

### Custom Configuration

```bash
# In your .env:
SECURITY_LINTER_MIN_SEVERITY=high
SECURITY_LINTER_ROUTE_PREFIX=admin/security
SECURITY_LINTER_LIVEWIRE=true
```
