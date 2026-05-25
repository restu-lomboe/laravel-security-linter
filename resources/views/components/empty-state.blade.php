{{--
    Shown when the scan finds zero issues.
    <x-security-linter::empty-state />
--}}
<div class="text-center py-24 px-6">
    <div class="inline-flex items-center justify-center w-16 h-16 rounded-full mb-6"
         style="background:#0d2910; border:1px solid #1ede6030;">
        <svg class="w-8 h-8" fill="none" stroke="#1ede60" stroke-width="1.5" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round"
                  d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z"/>
        </svg>
    </div>
    <h2 class="text-lg font-medium mb-2" style="color:#c9d1d9;">No issues found</h2>
    <p class="text-sm" style="color:#6e7681;">
        All {{ $scannedFiles ?? 0 }} scanned files passed the security checks.
    </p>
</div>
