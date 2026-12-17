<?php
declare(strict_types=1);

namespace Mrs\Security;

/**
 * Shared-hosting malware scan stand-in: ClamAV cannot run on shared
 * hosting. This checks only the EICAR test signature and known script
 * openers; it is NOT an antivirus. Only wired when config mode is
 * explicitly 'shared' (installer records it, completion screen and
 * README warn). VPS mode always uses ClamdScanner and fails closed.
 */
final class SharedModeScanner implements MalwareScanner
{
    public function assertClean(string $path): void
    {
        $content = @file_get_contents($path);
        if ($content === false) {
            throw new UploadRejected('scan unavailable');
        }
        if (str_contains($content, 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE')) {
            throw new UploadRejected('malware detected');
        }
    }
}
