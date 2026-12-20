<?php
declare(strict_types=1);

/**
 * Dependency-free test runner (PHPUnit runs the same assertions in CI).
 * Usage: php app/tests/run.php   (exit 1 on any failure)
 */

require dirname(__DIR__) . '/src/Bootstrap.php';
Mrs\Bootstrap::register();

$GLOBALS['mrs_tests'] = 0;
$GLOBALS['mrs_failures'] = 0;

function check(string $name, bool $condition): void
{
    $GLOBALS['mrs_tests']++;
    if (!$condition) {
        $GLOBALS['mrs_failures']++;
        fwrite(STDERR, "FAIL: $name\n");
    }
}

function checkThrows(string $name, callable $fn): void
{
    try {
        $fn();
        check($name, false);
    } catch (Throwable) {
        check($name, true);
    }
}

// Explicit list (SPEC 10.3: no variable include paths). Add new suites here.
require __DIR__ . '/CryptoTest.php';
require __DIR__ . '/AuthTest.php';
require __DIR__ . '/WsTest.php';
require __DIR__ . '/LabourFileTest.php';
require __DIR__ . '/PaymentCompanyTest.php';
require __DIR__ . '/MatrixTest.php';
require __DIR__ . '/V11Test.php';
require __DIR__ . '/SharedModeTest.php';
require __DIR__ . '/MultiCompanyTest.php';
require __DIR__ . '/DeleteTest.php';
require __DIR__ . '/ReportTest.php';
require __DIR__ . '/OpenSslFallbackTest.php';
require __DIR__ . '/RecoveryMissingFileTest.php';
require __DIR__ . '/ExportTest.php';
require __DIR__ . '/ImportTest.php';
require __DIR__ . '/PdfUploadTest.php';
require __DIR__ . '/BackupTest.php';

$total = $GLOBALS['mrs_tests'];
$failures = $GLOBALS['mrs_failures'];
echo "tests: $total, failures: $failures\n";
exit($failures === 0 ? 0 : 1);
