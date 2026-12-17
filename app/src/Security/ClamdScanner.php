<?php
declare(strict_types=1);

namespace Mrs\Security;

/** ClamAV clamd INSTREAM client over a unix socket (SPEC 11.6). */
final class ClamdScanner implements MalwareScanner
{
    public function __construct(private string $socketPath)
    {
    }

    public function assertClean(string $path): void
    {
        $socket = @stream_socket_client(
            'unix://' . $this->socketPath, $errno, $errstr, 10
        );
        if ($socket === false) {
            throw new UploadRejected('malware scanner unavailable');
        }
        try {
            fwrite($socket, "zINSTREAM\0");
            $handle = fopen($path, 'rb');
            if ($handle === false) {
                throw new UploadRejected('unreadable upload');
            }
            while (!feof($handle)) {
                $chunk = fread($handle, 65536);
                if ($chunk === false || $chunk === '') {
                    break;
                }
                fwrite($socket, pack('N', strlen($chunk)) . $chunk);
            }
            fclose($handle);
            fwrite($socket, pack('N', 0));
            $response = '';
            while (!feof($socket)) {
                $part = fread($socket, 4096);
                if ($part === false || $part === '') {
                    break;
                }
                $response .= $part;
            }
        } finally {
            fclose($socket);
        }
        if (str_contains($response, 'FOUND')) {
            throw new UploadRejected('malware detected');
        }
        if (!str_contains($response, 'OK')) {
            throw new UploadRejected('malware scan failed');
        }
    }
}
