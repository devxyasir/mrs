<?php
declare(strict_types=1);

$scriptName = $_SERVER['SCRIPT_NAME'] ?? '';
$scriptDir = is_string($scriptName) ? dirname($scriptName) : '';
$requestUri = $_SERVER['REQUEST_URI'] ?? '/';
$_SERVER['MRS_BASE_PATH'] = ($scriptDir === '/' || $scriptDir === '\\' || $scriptDir === '.') ? '' : $scriptDir;
if (is_string($requestUri) && $scriptDir !== '' && $scriptDir !== '/' && $scriptDir !== '\\' && $scriptDir !== '.') {
    $path = parse_url($requestUri, PHP_URL_PATH);
    $query = parse_url($requestUri, PHP_URL_QUERY);
    if (is_string($path) && str_starts_with($path, $scriptDir . '/')) {
        $path = substr($path, strlen($scriptDir));
        $_SERVER['REQUEST_URI'] = $path . (is_string($query) && $query !== '' ? '?' . $query : '');
    } elseif ($path === $scriptDir) {
        $_SERVER['REQUEST_URI'] = '/' . (is_string($query) && $query !== '' ? '?' . $query : '');
    }
}
require __DIR__ . '/public/index.php';
