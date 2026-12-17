<?php
declare(strict_types=1);

namespace Mrs;

/**
 * Minimal PSR-4 autoloader so the code runs before Composer is installed.
 * In production Composer's autoloader replaces this (SPEC 3).
 */
final class Bootstrap
{
    public static function register(): void
    {
        spl_autoload_register(static function (string $class): void {
            $prefix = 'Mrs\\';
            if (!str_starts_with($class, $prefix)) {
                return;
            }
            $relative = str_replace('\\', '/', substr($class, strlen($prefix)));
            if (preg_match('#^[A-Za-z0-9_/]+$#', $relative) !== 1) {
                return;
            }
            $path = __DIR__ . '/' . $relative . '.php';
            if (is_file($path)) {
                require $path;
            }
        });
    }

    /**
     * Fail closed if a required extension is missing (SPEC 3, 11).
     * @param list<string> $extensions
     */
    public static function requireExtensions(array $extensions): void
    {
        foreach ($extensions as $extension) {
            if (!extension_loaded($extension)) {
                throw new \RuntimeException('required extension missing');
            }
        }
    }
}
