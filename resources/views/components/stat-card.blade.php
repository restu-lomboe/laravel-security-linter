{{--
    <x-security-linter::stat-card severity="critical" :count="5" />
--}}
@props(['severity' => 'info', 'count' => 0, 'active' => true])

@php
$colors = [
    'critical' => ['bg' => '#3d0d0d', 'border' => '#f85149', 'text' => '#f85149'],
    'high'     => ['bg' => '#3d1f00', 'border' => '#f0883e', 'text' => '#f0883e'],
    'medium'   => ['bg' => '#2d2a00', 'border' => '#e3b341', 'text' => '#e3b341'],
    'low'      => ['bg' => '#0d1f3c', 'border' => '#58a6ff', 'text' => '#58a6ff'],
    'info'     => ['bg' => '#161b22', 'border' => '#6e7681', 'text' => '#8b949e'],
][$severity] ?? ['bg' => '#161b22', 'border' => '#6e7681', 'text' => '#8b949e'];
@endphp

<div {{ $attributes->merge(['class' => 'rounded-lg p-4 text-left border cursor-pointer transition-all']) }}
     style="background:{{ $colors['bg'] }}; border-color:{{ $colors['border'] }}40; {{ $active ? "box-shadow:0 0 0 1px {$colors['border']}40" : 'opacity:0.55' }}">
    <div class="text-2xl font-semibold" style="color:{{ $colors['text'] }}">
        {{ number_format($count) }}
    </div>
    <div class="text-[11px] mt-1 uppercase tracking-widest" style="color:{{ $colors['text'] }}; opacity:0.7">
        {{ $severity }}
    </div>
</div>
