<?php
declare(strict_types=1);

/**
 * Shared-hosting entry shim (Apache/LiteSpeed, e.g. Hostinger).
 *
 * The real front controller is public/index.php, designed for a web
 * root pointing at public/ (nginx template in docs/deploy/). When the
 * package is extracted into a domain/subdomain root instead, this
 * shim is what the server finds; the root .htaccess routes requests
 * here and maps /assets/* to public/assets/*. On a VPS with the web
 * root at public/, this file is never used.
 */

// Subfolder installs (public_html/mrs/): record the base path for
// the front controller (URLs, cookie path, redirects) and strip it
// from REQUEST_URI (/mrs/install -> /install). Shell/installer
// assets are relative or base-prefixed, so any folder name works.
$scriptName = $_SERVER['SCRIPT_NAME'] ?? '';
$scriptDir = is_string($scriptName) ? dirname($scriptName) : '';
$requestUri = $_SERVER['REQUEST_URI'] ?? '/';
$_SERVER['MRS_BASE_PATH'] = ($scriptDir === '/' || $scriptDir === '\\'
    || $scriptDir === '.') ? '' : $scriptDir;
if (is_string($requestUri) && $scriptDir !== '' && $scriptDir !== '/'
    && $scriptDir !== '\\' && $scriptDir !== '.') {
    $path = parse_url($requestUri, PHP_URL_PATH);
    $query = parse_url($requestUri, PHP_URL_QUERY);
    if (is_string($path) && str_starts_with($path, $scriptDir . '/')) {
        $path = substr($path, strlen($scriptDir));
        $_SERVER['REQUEST_URI'] = $path
            . (is_string($query) && $query !== '' ? '?' . $query : '');
    } elseif ($path === $scriptDir) {
        $_SERVER['REQUEST_URI'] = '/'
            . (is_string($query) && $query !== '' ? '?' . $query : '');
    }
}

require __DIR__ . '/public/index.php';
