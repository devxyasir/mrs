<?php
declare(strict_types=1);

/**
 * qpdf sidecar (SPEC 11.5, OPEN-DECISIONS #8). The ONLY process allowed
 * to spawn qpdf, with fixed argv and a 10 s timeout. Listens on a unix
 * socket; protocol: "CHECK <abs-path>\n" -> "OK <pages>\n" | "FAIL\n".
 * Paths must be inside the upload tmp dir. Runs as its own user with
 * read-only access to tmp (see docs/deploy/mrs-qpdf.service).
 * This file is exempt from the checker's proc_open ban by allowlist.
 */

$socketPath = getenv('MRS_QPDF_SOCKET') ?: '/run/mrs/qpdf.sock';
$tmpDir = getenv('MRS_TMP_DIR') ?: '/srv/mrs/tmp';
$qpdf = getenv('MRS_QPDF_BIN') ?: '/usr/bin/qpdf';

@unlink($socketPath);
$server = stream_socket_server('unix://' . $socketPath, $errno, $errstr);
if ($server === false) {
    fwrite(STDERR, "qpdf sidecar: cannot listen\n");
    exit(1);
}
chmod($socketPath, 0660);

while ($conn = @stream_socket_accept($server, -1)) {
    $line = fgets($conn, 1024);
    $reply = "FAIL\n";
    if (is_string($line)
        && preg_match('#^CHECK (/[A-Za-z0-9/_.\-]+)$#', trim($line), $m) === 1) {
        $path = $m[1];
        $realTmp = realpath($tmpDir);
        $realPath = realpath($path);
        if ($realTmp !== false && $realPath !== false
            && str_starts_with($realPath, $realTmp . '/')
            && is_file($realPath)) {
            $process = proc_open(
                [$qpdf, '--check', '--', $realPath],
                [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes
            );
            if (is_resource($process)) {
                stream_set_blocking($pipes[1], false);
                stream_set_blocking($pipes[2], false);
                $deadline = time() + 10;
                $status = proc_get_status($process);
                while ($status['running'] && time() < $deadline) {
                    usleep(50000);
                    $status = proc_get_status($process);
                }
                if ($status['running']) {
                    proc_terminate($process, 9);
                }
                fclose($pipes[1]);
                fclose($pipes[2]);
                $exit = proc_close($process);
                if ($exit === 0) {
                    // Page count via fixed argv as well.
                    $count = proc_open(
                        [$qpdf, '--show-npages', '--', $realPath],
                        [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                        $countPipes
                    );
                    if (is_resource($count)) {
                        $out = stream_get_contents($countPipes[1]);
                        fclose($countPipes[1]);
                        fclose($countPipes[2]);
                        proc_close($count);
                        $pages = (int) trim((string) $out);
                        if ($pages >= 1) {
                            $reply = 'OK ' . $pages . "\n";
                        }
                    }
                }
            }
        }
    }
    fwrite($conn, $reply);
    fclose($conn);
}
