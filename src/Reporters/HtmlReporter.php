<?php

namespace Developerawam\SecurityLinter\Reporters;

use Developerawam\SecurityLinter\Support\ScanResult;
use Illuminate\Console\OutputStyle;

class HtmlReporter
{
    protected array $severityColors = [
        'critical' => '#f85149',
        'high'     => '#f0883e',
        'medium'   => '#e3b341',
        'low'      => '#58a6ff',
        'info'     => '#8b949e',
    ];

    public function __construct(protected OutputStyle $output) {}

    /** @param ScanResult[] $results */
    public function report(array $results, ?string $outputPath = null): void
    {
        $path = $outputPath ?? storage_path(
            'logs/security-lint-'.now()->format('Y-m-d_His').'.html'
        );

        // Try to render via Blade (requires app context)
        $html = $this->tryBladeRender($results);

        // Fallback to self-contained inline HTML for pure CLI / export use
        if ($html === null) {
            $html = $this->buildStandaloneHtml($results);
        }

        file_put_contents($path, $html);
        $this->output->writeln("<fg=green>HTML report written to: {$path}</fg=green>");
    }

    // ──────────────────────────────────────────────────────────────────────────

    /**
     * Render via the package Blade view if the Laravel app is fully booted.
     */
    protected function tryBladeRender(array $results): ?string
    {
        try {
            if (! function_exists('view') || ! app()->bound('view')) {
                return null;
            }

            $summary = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0];
            foreach ($results as $r) {
                $summary[$r->severity]++;
            }

            $report = [
                'generated_at'  => now()->format('Y-m-d H:i:s T'),
                'total'         => count($results),
                'scanned_files' => 0, // unknown in CLI context
                'summary'       => $summary,
                'issues'        => array_map(fn ($r) => $r->toArray(), $results),
            ];

            return view('security-linter::report', compact('report'))->render();
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * Standalone self-contained HTML — no Laravel required (pure file export).
     * Embeds the same Tailwind CDN + Alpine so the file works when opened
     * directly in a browser without a running server.
     */
    protected function buildStandaloneHtml(array $results): string
    {
        $summary = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0];
        foreach ($results as $r) {
            $summary[$r->severity]++;
        }

        $total   = count($results);
        $date    = now()->format('Y-m-d H:i:s');
        $json    = json_encode([
            'generated_at'  => $date,
            'total'         => $total,
            'scanned_files' => 0,
            'summary'       => $summary,
            'issues'        => array_map(fn ($r) => $r->toArray(), $results),
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        return <<<HTML
<!DOCTYPE html>
<html lang="en" class="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Lint Report — {$date}</title>
    <script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4"></script>
    <script defer src="https://cdn.jsdelivr.net/npm/alpinejs@3.x.x/dist/cdn.min.js"></script>
    <link href="https://fonts.googleapis.com/css2?family=Geist+Mono:wght@300;400;500;600&display=swap" rel="stylesheet">
    <style>
        * { font-family: 'Geist Mono', ui-monospace, monospace; }
        body { background:#080b0f; color:#c9d1d9; }
        body::before {
            content:''; position:fixed; inset:0; pointer-events:none; z-index:9999;
            background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,0,0,.03) 2px,rgba(0,0,0,.03) 4px);
        }
        ::-webkit-scrollbar { width:4px; } ::-webkit-scrollbar-track { background:#0d1117; }
        ::-webkit-scrollbar-thumb { background:#30363d; border-radius:2px; }
    </style>
</head>
<body x-data="reportApp({$json})" x-init="init()" class="min-h-screen p-8">
    <div class="max-w-6xl mx-auto">
        <h1 class="text-xl font-semibold mb-1" style="color:#c9d1d9">Security Lint Report</h1>
        <p class="text-xs mb-8" style="color:#6e7681">{$date} · {$total} issue(s) found</p>

        <!-- Stats -->
        <div class="grid grid-cols-5 gap-3 mb-8">
            <template x-for="[sev, count] in Object.entries(report.summary)" :key="sev">
                <div @click="toggleSeverity(sev)"
                     :style="\`opacity:\${activeSeverities.includes(sev)?1:.4}; cursor:pointer; padding:1rem; border-radius:.5rem; border:1px solid \${sevColor(sev)}40; background:\${sevBg(sev)}\`">
                    <div class="text-2xl font-semibold" :style="\`color:\${sevColor(sev)}\`" x-text="count"></div>
                    <div class="text-[11px] mt-1 uppercase tracking-widest" :style="\`color:\${sevColor(sev)};opacity:.7\`" x-text="sev"></div>
                </div>
            </template>
        </div>

        <!-- Search & Sort -->
        <div class="flex gap-3 mb-6">
            <input x-model.debounce.200ms="search" placeholder="search file, rule, message..."
                   class="flex-1 rounded-lg px-4 py-2.5 text-sm"
                   style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;outline:none">
            <select x-model="sortBy" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:.5rem;padding:.625rem .75rem;font-size:.875rem">
                <option value="severity">Sort: Severity</option>
                <option value="file">Sort: File</option>
                <option value="rule">Sort: Rule</option>
                <option value="line">Sort: Line</option>
            </select>
        </div>

        <!-- Table -->
        <div style="border:1px solid #21262d;border-radius:.5rem;overflow:hidden">
            <template x-for="(issue, idx) in filteredIssues" :key="idx">
                <div @click="toggleExpand(idx)"
                     style="border-bottom:1px solid #21262d;cursor:pointer"
                     :style="\`border-left:2px solid \${sevColor(issue.severity)}\`">
                    <div class="grid grid-cols-[110px_1fr_180px_80px] gap-0">
                        <div class="px-4 py-3.5">
                            <span class="text-[10px] font-bold uppercase px-2 py-0.5 rounded"
                                  :style="\`background:\${sevBg(issue.severity)};border:1px solid \${sevColor(issue.severity)}60;color:\${sevColor(issue.severity)}\`"
                                  x-text="issue.severity"></span>
                        </div>
                        <div class="px-4 py-3.5">
                            <p class="text-[11px] mb-1 truncate" style="color:#58a6ff" x-text="shortPath(issue.file)"></p>
                            <p class="text-sm" style="color:#c9d1d9" x-text="issue.message"></p>
                        </div>
                        <div class="px-4 py-3.5 pt-4 text-[11px]" style="color:#8b949e" x-text="issue.rule"></div>
                        <div class="px-4 py-3.5 pt-4 text-[13px]" style="color:#6e7681" x-text="\`L\${issue.line}\`"></div>
                    </div>
                    <div x-show="expandedIdx===idx" class="px-4 pb-4 space-y-2">
                        <template x-if="issue.snippet">
                            <div class="text-xs px-3 py-2 rounded" style="background:#0d1117;border:1px solid #21262d;color:#8b949e" x-text="issue.snippet"></div>
                        </template>
                        <template x-if="issue.suggestion">
                            <p class="text-xs" style="color:#3fb950" x-text="\`→ \${issue.suggestion}\`"></p>
                        </template>
                    </div>
                </div>
            </template>
            <div x-show="filteredIssues.length===0" class="py-16 text-center text-sm" style="color:#6e7681">
                No issues match the current filters.
            </div>
        </div>
    </div>

<script>
function reportApp(report) {
    return {
        report, allIssues: report.issues??[], search:'', sortBy:'severity', sortDir:'desc',
        activeSeverities:['critical','high','medium','low','info'], expandedIdx:null,
        severityOrder:{critical:5,high:4,medium:3,low:2,info:1},
        sevColor(s){return{critical:'#f85149',high:'#f0883e',medium:'#e3b341',low:'#58a6ff',info:'#8b949e'}[s]||'#8b949e'},
        sevBg(s){return{critical:'#3d0d0d',high:'#3d1f00',medium:'#2d2a00',low:'#0d1f3c',info:'#161b22'}[s]||'#161b22'},
        init(){},
        get filteredIssues(){
            let i=this.allIssues.filter(x=>this.activeSeverities.includes(x.severity)&&(!this.search||(x.file+x.rule+x.message).toLowerCase().includes(this.search.toLowerCase())));
            return i.sort((a,b)=>{
                let va=this.sortBy==='severity'?this.severityOrder[a.severity]:this.sortBy==='line'?a.line:(a[this.sortBy]||'').toLowerCase();
                let vb=this.sortBy==='severity'?this.severityOrder[b.severity]:this.sortBy==='line'?b.line:(b[this.sortBy]||'').toLowerCase();
                return va<vb?(this.sortDir==='asc'?-1:1):va>vb?(this.sortDir==='asc'?1:-1):0;
            });
        },
        toggleSeverity(s){let i=this.activeSeverities.indexOf(s);i===-1?this.activeSeverities.push(s):this.activeSeverities.length>1&&this.activeSeverities.splice(i,1)},
        toggleExpand(i){this.expandedIdx=this.expandedIdx===i?null:i},
        shortPath(f){let p=f.replace(/\\\\/g,'/').split('/');let i=p.indexOf('app')!==-1?p.indexOf('app'):Math.max(0,p.length-3);return p.slice(i).join('/')},
    };
}
</script>
</body>
</html>
HTML;
    }

    private function summarize(array $results): array
    {
        $summary = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0];
        foreach ($results as $r) {
            $summary[$r->severity]++;
        }

        return $summary;
    }
}
