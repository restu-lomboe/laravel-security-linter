{{--
    security-linter::layouts.app
    ─────────────────────────────────────────────────────────────────────────────
    Livewire-compatible full-page layout (works with Livewire v2, v3, and v13+).

    Usage in a Livewire full-page component:
        protected string $layout = 'security-linter::layouts.app';

    Or via the attribute (Livewire v3+):
        #[Layout('security-linter::layouts.app')]
--}}
<!DOCTYPE html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}" class="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="csrf-token" content="{{ csrf_token() }}">

    <title>{{ $title ?? 'Security Lint Report' }} — {{ config('app.name') }}</title>

    {{-- Tailwind v4 --}}
    <script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4"></script>

    {{-- Alpine.js v3 (skip if Livewire already loads it) --}}
    @if(! config('security-linter.livewire.enabled'))
        <script defer src="https://cdn.jsdelivr.net/npm/alpinejs@3.x.x/dist/cdn.min.js"></script>
    @endif

    {{-- Geist Mono --}}
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Geist+Mono:wght@300;400;500;600&family=Geist:wght@300;400;500&display=swap"
          rel="stylesheet">

    {{-- Livewire v3+ styles (no-op if not installed) --}}
    @if(config('security-linter.livewire.enabled'))
        @livewireStyles
    @endif

    @stack('head')
</head>

<body class="min-h-screen" style="background:#080b0f; color:#c9d1d9; font-family:'Geist Mono',ui-monospace,monospace;">

    {{ $slot }}

    {{-- Livewire v3+ scripts (no-op if not installed) --}}
    @if(config('security-linter.livewire.enabled'))
        @livewireScripts
    @endif

    @stack('scripts')
</body>
</html>
