{{--
    <x-security-linter::severity-badge severity="critical" />
--}}
@props(['severity' => 'info'])

@php
$styles = match($severity) {
    'critical' => 'background:#3d0d0d; border-color:#f85149; color:#f85149;',
    'high'     => 'background:#3d1f00; border-color:#f0883e; color:#f0883e;',
    'medium'   => 'background:#2d2a00; border-color:#e3b341; color:#e3b341;',
    'low'      => 'background:#0d1f3c; border-color:#58a6ff; color:#58a6ff;',
    default    => 'background:#161b22; border-color:#6e7681; color:#8b949e;',
};
@endphp

<span {{ $attributes->merge(['class' => 'inline-block text-[10px] font-semibold uppercase tracking-wider px-2 py-0.5 rounded border']) }}
      style="{{ $styles }}">
    {{ $severity }}
</span>
