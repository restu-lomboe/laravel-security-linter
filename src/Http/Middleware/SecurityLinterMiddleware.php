<?php

namespace Developerawam\SecurityLinter\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class SecurityLinterMiddleware
{
    public function handle(Request $request, Closure $next): Response
    {
        // Gate the report behind an authorization callback defined in config.
        // By default it is only accessible when APP_DEBUG=true or APP_ENV=local.
        $gate = config('security-linter.route.gate');

        if ($gate && is_callable($gate)) {
            if (! $gate($request)) {
                abort(403, 'Security Linter report is not accessible in this environment.');
            }

            return $next($request);
        }

        // Default: allow only local/debug
        if (! app()->isLocal() && ! config('app.debug')) {
            abort(403, 'Security Linter report is only accessible in local/debug environments.');
        }

        return $next($request);
    }
}
