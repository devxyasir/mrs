<?php
declare(strict_types=1);

namespace Mrs\Security;

/**
 * qpdf sidecar client. Protocol (one line each way):
 *   request:  "CHECK <absolute-path>\n"   (path must be under tmp dir;
 *             the sidecar validates this and runs qpdf --check with a
 *             fixed argv and 10 s timeout)
 *   response: "OK <pages>\n" or "FAIL\n"
 */
final class SidecarPdfChecker implements PdfChecker
{
    public function __construct(private string $socketPath)
    {
    }

    public function check(string $path): int
    {
        $socket = @stream_socket_client(
            'unix://' . $this->socketPath, $errno, $errstr, 15
        );
        if ($socket === false) {
            throw new UploadRejected('pdf checker unavailable');
        }
        try {
            fwrite($socket, 'CHECK ' . $path . "\n");
            $response = fgets($socket, 256);
        } finally {
            fclose($socket);
        }
        if (!is_string($response)
            || preg_match('/^OK ([0-9]+)$/', trim($response), $m) !== 1) {
            throw new UploadRejected('pdf structural check failed');
        }
        $pages = (int) $m[1];
        if ($pages < 1 || $pages >= 100) {
            throw new UploadRejected('pdf page count out of range');
        }
        return $pages;
    }
}
