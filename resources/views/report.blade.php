<!DOCTYPE html>
<html lang="en" class="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Lint Report — {{ config('app.name') }}</title>

    {{-- Tailwind v4 via CDN (for package use; in real apps use vite plugin) --}}
    <script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4"></script>

    {{-- Alpine.js v3 --}}
    <script defer src="https://cdn.jsdelivr.net/npm/alpinejs@3.x.x/dist/cdn.min.js"></script>

    {{-- Geist Mono — terminal-native feel --}}
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Geist+Mono:wght@300;400;500;600&family=Geist:wght@300;400;500&display=swap" rel="stylesheet">

    <style>
        :root {
            --font-mono: 'Geist Mono', ui-monospace, monospace;
            --font-sans: 'Geist', ui-sans-serif, sans-serif;
        }

        * { font-family: var(--font-mono); }

        body {
            background-color: #080b0f;
            color: #c9d1d9;
        }

        /* Severity color tokens */
        .sev-critical { --sev-bg: #3d0d0d; --sev-border: #f85149; --sev-text: #f85149; }
        .sev-high     { --sev-bg: #3d1f00; --sev-border: #f0883e; --sev-text: #f0883e; }
        .sev-medium   { --sev-bg: #2d2a00; --sev-border: #e3b341; --sev-text: #e3b341; }
        .sev-low      { --sev-bg: #0d1f3c; --sev-border: #58a6ff; --sev-text: #58a6ff; }
        .sev-info     { --sev-bg: #161b22; --sev-border: #6e7681; --sev-text: #8b949e; }

        .sev-badge {
            background-color: var(--sev-bg);
            border: 1px solid var(--sev-border);
            color: var(--sev-text);
        }

        .sev-row-border { border-left: 2px solid var(--sev-border); }

        /* Scanline overlay for aesthetic */
        body::before {
            content: '';
            position: fixed;
            inset: 0;
            background: repeating-linear-gradient(
                0deg,
                transparent,
                transparent 2px,
                rgba(0,0,0,0.03) 2px,
                rgba(0,0,0,0.03) 4px
            );
            pointer-events: none;
            z-index: 9999;
        }

        /* Grid background */
        .grid-bg {
            background-image:
                linear-gradient(rgba(30,215,96,0.03) 1px, transparent 1px),
                linear-gradient(90deg, rgba(30,215,96,0.03) 1px, transparent 1px);
            background-size: 40px 40px;
        }

        /* Custom scrollbar */
        ::-webkit-scrollbar { width: 4px; height: 4px; }
        ::-webkit-scrollbar-track { background: #0d1117; }
        ::-webkit-scrollbar-thumb { background: #30363d; border-radius: 2px; }
        ::-webkit-scrollbar-thumb:hover { background: #58a6ff; }

        /* Input / select focus */
        .search-input {
            background: #0d1117;
            border: 1px solid #30363d;
            color: #c9d1d9;
            transition: border-color 0.15s;
        }
        .search-input:focus {
            outline: none;
            border-color: #58a6ff;
            box-shadow: 0 0 0 3px rgba(88,166,255,0.1);
        }
        .search-input::placeholder { color: #6e7681; }

        /* Table row hover */
        .issue-row { transition: background 0.1s; }
        .issue-row:hover { background: rgba(255,255,255,0.025); }

        /* Animated counter */
        @keyframes countUp {
            from { opacity: 0; transform: translateY(6px); }
            to   { opacity: 1; transform: translateY(0); }
        }
        .stat-num { animation: countUp 0.4s ease both; }

        /* Staggered fade-in for rows */
        @keyframes rowIn {
            from { opacity: 0; transform: translateX(-6px); }
            to   { opacity: 1; transform: translateX(0); }
        }
        [x-show] { animation: rowIn 0.2s ease both; }

        /* Active filter pill */
        .filter-btn { transition: all 0.15s; border: 1px solid #30363d; }
        .filter-btn.active { border-color: currentColor; background: rgba(255,255,255,0.07); }
        .filter-btn:hover:not(.active) { border-color: #6e7681; }

        /* Sort indicator */
        .sort-btn { transition: color 0.15s; }
        .sort-btn:hover { color: #c9d1d9; }
        .sort-btn.sorted { color: #58a6ff; }

        /* Snippet block */
        .snippet-block {
            background: #0d1117;
            border: 1px solid #21262d;
            border-left: 3px solid var(--sev-border);
        }

        /* Suggestion highlight */
        .suggestion-text { color: #3fb950; }
        .suggestion-text::before { content: '→ '; opacity: 0.5; }

        /* Progress bar for severity distribution */
        .distrib-bar { transition: width 0.6s cubic-bezier(0.4,0,0.2,1); }

        /* Pulse on critical count */
        @keyframes pulse-red {
            0%, 100% { box-shadow: 0 0 0 0 rgba(248,81,73,0); }
            50%       { box-shadow: 0 0 0 6px rgba(248,81,73,0.15); }
        }
        .critical-pulse { animation: pulse-red 2.5s ease infinite; }

        /* Header glow line */
        .header-line {
            background: linear-gradient(90deg, #1ede60 0%, #58a6ff 40%, transparent 80%);
            height: 1px;
        }
    </style>
</head>

<body class="min-h-screen grid-bg"
      x-data="reportApp({{ json_encode($report) }})"
      x-init="init()">

    {{-- ───── TOP HEADER ───── --}}
    <header class="border-b border-[#21262d] sticky top-0 z-50"
            style="background: rgba(8,11,15,0.95); backdrop-filter: blur(12px);">
        <div class="header-line"></div>
        <div class="max-w-7xl mx-auto px-6 py-4 flex items-center justify-between gap-4">
            <div class="flex items-center gap-3">
                <div class="w-7 h-7 rounded flex items-center justify-center text-xs font-semibold"
                     style="background:#1ede6018; border:1px solid #1ede6040; color:#1ede60">
                    S
                </div>
                <div>
                    <h1 class="text-sm font-medium text-[#c9d1d9] leading-none">
                        security-linter
                    </h1>
                    <p class="text-[11px] text-[#6e7681] mt-0.5">
                        {{ config('app.name') }} · {{ $report['generated_at'] }}
                    </p>
                </div>
            </div>

            <div class="flex items-center gap-2 text-xs text-[#8b949e]">
                <span class="px-2 py-1 rounded border border-[#30363d]">
                    {{ $report['scanned_files'] }} files scanned
                </span>
                <span x-show="filteredCount < totalCount"
                      class="px-2 py-1 rounded border border-[#58a6ff30] text-[#58a6ff]"
                      x-text="`${filteredCount} of ${totalCount} shown`">
                </span>
            </div>
        </div>
    </header>

    <main class="max-w-7xl mx-auto px-6 py-8 space-y-8">

        {{-- ───── SUMMARY STATS ───── --}}
        <section class="grid grid-cols-2 md:grid-cols-5 gap-3">
            @php
                $severities = [
                    'critical' => ['label' => 'Critical', 'color' => '#f85149'],
                    'high'     => ['label' => 'High',     'color' => '#f0883e'],
                    'medium'   => ['label' => 'Medium',   'color' => '#e3b341'],
                    'low'      => ['label' => 'Low',      'color' => '#58a6ff'],
                    'info'     => ['label' => 'Info',     'color' => '#8b949e'],
                ];
            @endphp

            @foreach ($severities as $key => $meta)
            <button @click="toggleSeverity('{{ $key }}')"
                    :class="activeSeverities.includes('{{ $key }}') ? 'ring-1 ring-[{{ $meta['color'] }}40]' : 'opacity-60 hover:opacity-80'"
                    class="sev-{{ $key }} sev-badge rounded-lg p-4 text-left transition-all cursor-pointer group">
                <div class="text-2xl font-semibold stat-num"
                     style="animation-delay: {{ $loop->index * 0.08 }}s">
                    {{ $report['summary'][$key] ?? 0 }}
                </div>
                <div class="text-[11px] mt-1 opacity-70 uppercase tracking-widest">
                    {{ $meta['label'] }}
                </div>
            </button>
            @endforeach
        </section>

        {{-- ───── SEVERITY DISTRIBUTION BAR ───── --}}
        @php
            $total = array_sum($report['summary']);
        @endphp
        @if ($total > 0)
        <section class="rounded-lg border border-[#21262d] p-4"
                 style="background:#0d1117;">
            <p class="text-[11px] text-[#6e7681] uppercase tracking-widest mb-3">Distribution</p>
            <div class="flex rounded-full overflow-hidden h-2 gap-px">
                @foreach ($severities as $key => $meta)
                    @php $pct = $total > 0 ? round(($report['summary'][$key] ?? 0) / $total * 100, 1) : 0 @endphp
                    @if ($pct > 0)
                    <div class="distrib-bar h-full rounded-sm"
                         style="width:{{ $pct }}%; background:{{ $meta['color'] }}; transition-delay:{{ $loop->index * 0.1 }}s"
                         title="{{ $meta['label'] }}: {{ $pct }}%">
                    </div>
                    @endif
                @endforeach
            </div>
            <div class="flex gap-4 mt-3 flex-wrap">
                @foreach ($severities as $key => $meta)
                    @php $pct = $total > 0 ? round(($report['summary'][$key] ?? 0) / $total * 100, 1) : 0 @endphp
                    @if ($pct > 0)
                    <span class="text-[11px] text-[#8b949e]">
                        <span style="color:{{ $meta['color'] }}">■</span>
                        {{ $meta['label'] }} {{ $pct }}%
                    </span>
                    @endif
                @endforeach
            </div>
        </section>
        @endif

        {{-- ───── FILTERS & SEARCH ───── --}}
        <section class="flex flex-col sm:flex-row gap-3">
            {{-- Search --}}
            <div class="relative flex-1">
                <span class="absolute left-3 top-1/2 -translate-y-1/2 text-[#6e7681] text-xs select-none">/</span>
                <input type="text"
                       x-model.debounce.200ms="search"
                       placeholder="search file, rule, message..."
                       class="search-input w-full rounded-lg pl-7 pr-4 py-2.5 text-sm">
            </div>

            {{-- Sort --}}
            <select x-model="sortBy"
                    class="search-input rounded-lg px-3 py-2.5 text-sm cursor-pointer">
                <option value="severity">Sort: Severity</option>
                <option value="file">Sort: File</option>
                <option value="rule">Sort: Rule</option>
                <option value="line">Sort: Line</option>
            </select>

            {{-- Clear --}}
            <button x-show="search || activeSeverities.length < 5"
                    @click="resetFilters()"
                    class="px-4 py-2.5 rounded-lg text-sm border border-[#30363d] text-[#8b949e] hover:text-[#c9d1d9] hover:border-[#6e7681] transition-colors">
                Reset
            </button>
        </section>

        {{-- ───── ISSUES TABLE ───── --}}
        <section>
            {{-- No results --}}
            <div x-show="filteredIssues.length === 0"
                 class="text-center py-20 text-[#6e7681]">
                <div class="text-4xl mb-3">∅</div>
                <p class="text-sm">No issues match the current filters.</p>
            </div>

            {{-- Table --}}
            <div x-show="filteredIssues.length > 0"
                 class="rounded-lg border border-[#21262d] overflow-hidden">

                {{-- Table header --}}
                <div class="grid grid-cols-[110px_1fr_180px_90px] gap-0 border-b border-[#21262d] text-[11px] text-[#6e7681] uppercase tracking-widest"
                     style="background:#0d1117;">
                    <button @click="toggleSort('severity')"
                            :class="sortBy === 'severity' ? 'sorted' : ''"
                            class="sort-btn text-left px-4 py-3 flex items-center gap-1.5">
                        Severity
                        <span x-show="sortBy === 'severity'" x-text="sortDir === 'asc' ? '↑' : '↓'" class="text-[#58a6ff]"></span>
                    </button>
                    <button @click="toggleSort('file')"
                            :class="sortBy === 'file' ? 'sorted' : ''"
                            class="sort-btn text-left px-4 py-3 flex items-center gap-1.5">
                        File / Message
                        <span x-show="sortBy === 'file'" x-text="sortDir === 'asc' ? '↑' : '↓'" class="text-[#58a6ff]"></span>
                    </button>
                    <button @click="toggleSort('rule')"
                            :class="sortBy === 'rule' ? 'sorted' : ''"
                            class="sort-btn text-left px-4 py-3 flex items-center gap-1.5">
                        Rule
                        <span x-show="sortBy === 'rule'" x-text="sortDir === 'asc' ? '↑' : '↓'" class="text-[#58a6ff]"></span>
                    </button>
                    <button @click="toggleSort('line')"
                            :class="sortBy === 'line' ? 'sorted' : ''"
                            class="sort-btn text-left px-4 py-3 flex items-center gap-1.5">
                        Line
                        <span x-show="sortBy === 'line'" x-text="sortDir === 'asc' ? '↑' : '↓'" class="text-[#58a6ff]"></span>
                    </button>
                </div>

                {{-- Rows --}}
                <template x-for="(issue, idx) in paginatedIssues" :key="idx">
                    <div class="issue-row sev-row-border border-b border-[#21262d] last:border-b-0 cursor-pointer"
                         :class="`sev-${issue.severity}`"
                         @click="toggleExpand(idx)">

                        <div class="grid grid-cols-[110px_1fr_180px_90px] gap-0">
                            {{-- Severity badge --}}
                            <div class="px-4 py-3.5 flex items-start pt-4">
                                <span class="sev-badge sev-badge text-[10px] font-semibold uppercase tracking-wider px-2 py-0.5 rounded"
                                      :class="`sev-${issue.severity}`"
                                      x-text="issue.severity">
                                </span>
                            </div>

                            {{-- File + message --}}
                            <div class="px-4 py-3.5 min-w-0">
                                <p class="text-[11px] text-[#58a6ff] truncate mb-1"
                                   x-text="shortPath(issue.file)">
                                </p>
                                <p class="text-sm text-[#c9d1d9] leading-snug"
                                   x-text="issue.message">
                                </p>
                            </div>

                            {{-- Rule --}}
                            <div class="px-4 py-3.5 flex items-start pt-4">
                                <span class="text-[11px] text-[#8b949e] font-mono break-all"
                                      x-text="issue.rule">
                                </span>
                            </div>

                            {{-- Line --}}
                            <div class="px-4 py-3.5 flex items-start pt-4">
                                <span class="text-[13px] text-[#6e7681]"
                                      x-text="`L${issue.line}`">
                                </span>
                            </div>
                        </div>

                        {{-- Expanded detail --}}
                        <div x-show="expandedIdx === idx"
                             x-transition:enter="transition ease-out duration-150"
                             x-transition:enter-start="opacity-0 -translate-y-1"
                             x-transition:enter-end="opacity-100 translate-y-0"
                             class="px-4 pb-4 space-y-2"
                             @click.stop>

                            {{-- Snippet --}}
                            <template x-if="issue.snippet">
                                <div class="snippet-block rounded px-3 py-2.5 text-[12px] text-[#8b949e] overflow-x-auto"
                                     :class="`sev-${issue.severity}`">
                                    <span class="text-[#6e7681] select-none mr-2"
                                          x-text="`L${issue.line}`">
                                    </span>
                                    <span x-text="issue.snippet"></span>
                                </div>
                            </template>

                            {{-- Suggestion --}}
                            <template x-if="issue.suggestion">
                                <p class="suggestion-text text-[12px] pl-1"
                                   x-text="issue.suggestion">
                                </p>
                            </template>

                            {{-- Full path --}}
                            <p class="text-[11px] text-[#6e7681] pl-1 break-all" x-text="issue.file"></p>
                        </div>
                    </div>
                </template>
            </div>

            {{-- ───── PAGINATION ───── --}}
            <div x-show="totalPages > 1"
                 class="flex items-center justify-between mt-6 text-sm text-[#8b949e]">
                <div class="flex items-center gap-4">
                    <div class="flex items-center gap-2">
                        <label for="perPage" class="text-xs text-[#6e7681]">Per page:</label>
                        <select id="perPage"
                                x-model.number="perPage"
                                class="search-input rounded px-2 py-1.5 text-xs cursor-pointer w-16">
                            <option value="5">5</option>
                            <option value="10">10</option>
                            <option value="25">25</option>
                            <option value="50">50</option>
                            <option value="100">100</option>
                        </select>
                    </div>
                    <span x-text="`${filteredCount} total`" class="text-xs text-[#6e7681]"></span>
                </div>

                <div class="flex items-center gap-3">
                    <span x-text="`Page ${currentPage} of ${totalPages}`" class="text-xs"></span>
                    <div class="flex gap-2">
                        <button @click="prevPage()"
                                :disabled="currentPage === 1"
                                :class="currentPage === 1 ? 'opacity-30 cursor-not-allowed' : 'hover:text-[#c9d1d9] hover:border-[#6e7681]'"
                                class="px-3 py-1.5 rounded border border-[#30363d] text-xs transition-colors">
                            ← Prev
                        </button>
                        <template x-for="page in visiblePages" :key="page">
                            <button @click="goToPage(page)"
                                    :class="page === currentPage
                                        ? 'bg-[#21262d] border-[#58a6ff] text-[#58a6ff]'
                                        : 'border-[#30363d] hover:border-[#6e7681] hover:text-[#c9d1d9]'"
                                    class="w-8 h-8 rounded border text-xs transition-colors"
                                    x-text="page">
                            </button>
                        </template>
                        <button @click="nextPage()"
                                :disabled="currentPage === totalPages"
                                :class="currentPage === totalPages ? 'opacity-30 cursor-not-allowed' : 'hover:text-[#c9d1d9] hover:border-[#6e7681]'"
                                class="px-3 py-1.5 rounded border border-[#30363d] text-xs transition-colors">
                            Next →
                        </button>
                    </div>
                </div>
            </div>
        </section>

    </main>

    {{-- ───── FOOTER ───── --}}
    <footer class="border-t border-[#21262d] mt-12 py-6">
        <div class="max-w-7xl mx-auto px-6 flex items-center justify-between text-[11px] text-[#6e7681]">
            <span>developerawam/laravel-security-linter</span>
            <span>{{ $report['generated_at'] }}</span>
        </div>
    </footer>

<script>
function reportApp(report) {
    return {
        allIssues: report.issues ?? [],
        search: '',
        sortBy: 'severity',
        sortDir: 'desc',
        activeSeverities: ['critical', 'high', 'medium', 'low', 'info'],
        currentPage: 1,
        perPage: 10,
        expandedIdx: null,
        totalCount: 0,
        filteredCount: 0,

        severityOrder: { critical: 5, high: 4, medium: 3, low: 2, info: 1 },

        init() {
            this.totalCount = this.allIssues.length;
            this.$watch('search', () => this.currentPage = 1);
            this.$watch('activeSeverities', () => this.currentPage = 1);
            this.$watch('sortBy', () => this.currentPage = 1);
            this.$watch('perPage', () => this.currentPage = 1);
        },

        get filteredIssues() {
            let issues = this.allIssues.filter(i => {
                if (!this.activeSeverities.includes(i.severity)) return false;
                if (!this.search) return true;
                const q = this.search.toLowerCase();
                return i.file.toLowerCase().includes(q)
                    || i.rule.toLowerCase().includes(q)
                    || i.message.toLowerCase().includes(q);
            });

            issues = issues.sort((a, b) => {
                let va, vb;
                if (this.sortBy === 'severity') {
                    va = this.severityOrder[a.severity] ?? 0;
                    vb = this.severityOrder[b.severity] ?? 0;
                } else if (this.sortBy === 'line') {
                    va = a.line; vb = b.line;
                } else {
                    va = (a[this.sortBy] ?? '').toLowerCase();
                    vb = (b[this.sortBy] ?? '').toLowerCase();
                }
                if (va < vb) return this.sortDir === 'asc' ? -1 : 1;
                if (va > vb) return this.sortDir === 'asc' ? 1 : -1;
                return 0;
            });

            this.filteredCount = issues.length;
            return issues;
        },

        get paginatedIssues() {
            const start = (this.currentPage - 1) * this.perPage;
            return this.filteredIssues.slice(start, start + this.perPage);
        },

        get totalPages() {
            return Math.max(1, Math.ceil(this.filteredIssues.length / this.perPage));
        },

        get visiblePages() {
            const total = this.totalPages;
            const cur   = this.currentPage;
            if (total <= 7) return Array.from({length: total}, (_, i) => i + 1);
            const pages = new Set([1, total, cur, cur - 1, cur + 1].filter(p => p >= 1 && p <= total));
            return [...pages].sort((a, b) => a - b);
        },

        toggleSeverity(sev) {
            const idx = this.activeSeverities.indexOf(sev);
            if (idx === -1) {
                this.activeSeverities.push(sev);
            } else if (this.activeSeverities.length > 1) {
                this.activeSeverities.splice(idx, 1);
            }
        },

        toggleSort(col) {
            if (this.sortBy === col) {
                this.sortDir = this.sortDir === 'asc' ? 'desc' : 'asc';
            } else {
                this.sortBy  = col;
                this.sortDir = col === 'severity' ? 'desc' : 'asc';
            }
        },

        toggleExpand(idx) {
            this.expandedIdx = this.expandedIdx === idx ? null : idx;
        },

        shortPath(file) {
            const parts = file.replace(/\\/g, '/').split('/');
            const idx   = parts.indexOf('app') !== -1 ? parts.indexOf('app')
                        : parts.indexOf('routes') !== -1 ? parts.indexOf('routes')
                        : Math.max(0, parts.length - 3);
            return parts.slice(idx).join('/');
        },

        resetFilters() {
            this.search = '';
            this.activeSeverities = ['critical', 'high', 'medium', 'low', 'info'];
            this.currentPage = 1;
            this.expandedIdx = null;
        },

        prevPage() { if (this.currentPage > 1) this.currentPage--; },
        nextPage() { if (this.currentPage < this.totalPages) this.currentPage++; },
        goToPage(p) { this.currentPage = p; },
    };
}
</script>
</body>
</html>
