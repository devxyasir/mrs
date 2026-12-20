<?php
declare(strict_types=1);

namespace Mrs\Domain;

use Mrs\Crypto\BlindIndex;
use Mrs\Crypto\FieldCipher;
use Mrs\Crypto\FileCipher;
use Mrs\Crypto\Kms;
use Mrs\Crypto\Password;
use Mrs\Security\BuiltinPdfChecker;
use Mrs\Security\ClamdScanner;
use Mrs\Security\GdImageSanitizer;
use Mrs\Security\SharedModeScanner;
use Mrs\Security\SidecarPdfChecker;
use Mrs\Ws\Dispatcher;
use PDO;

/**
 * Builds services + dispatcher identically for the WS gateway (VPS)
 * and the HTTP API (shared hosting). Mode comes from config: 'shared'
 * swaps ClamAV/qpdf for built-in checks and persists upload state to
 * disk (each HTTP request is a fresh process); anything else is the
 * full SPEC stack and fails closed without its external services.
 */
final class AppFactory
{
    /**
     * @param array<string, mixed> $config app/config/config.php output
     * @return array{auth: AuthService, audit: Audit,
     *               services: Services, dispatcher: Dispatcher}
     */
    public static function build(array $config, PDO $db, Kms $kms): array
    {
        // Multi-company schema upgrade on boot: the front controller,
        // the shared-hosting HTTP API and the WS gateway all build
        // the app here, so an old single-company database is upgraded
        // idempotently before anything serves. Fails closed (generic
        // exception) on error.
        SchemaUpgrade::run($db);
        $shared = ($config['mode'] ?? 'vps') === 'shared';
        $passwords = new Password($kms, $config['breached_list'] ?? null);
        $fields = new FieldCipher($kms);
        $audit = new Audit($db, $kms);
        $auth = new AuthService($db, $passwords, $fields, $audit);
        $index = new BlindIndex($kms);
        $labour = new LabourService(
            $db, $kms, $fields, $index, $audit,
            (string) $config['storage_dir']
        );
        $files = new FileService(
            $db,
            $kms,
            $fields,
            new FileCipher($kms),
            $audit,
            $labour,
            new GdImageSanitizer(),
            $shared
                ? new SharedModeScanner()
                : new ClamdScanner((string) $config['clam_socket']),
            $shared
                ? new BuiltinPdfChecker()
                : new SidecarPdfChecker((string) $config['qpdf_socket']),
            (string) $config['storage_dir'],
            (string) $config['tmp_dir'],
            (string) $config['quarantine_dir'],
            $shared
        );
        $payments = new PaymentService(
            $db, $kms, $fields, $audit, $labour, $files
        );
        $company = new CompanyService(
            $db, $kms, $fields, $audit,
            (string) $config['storage_dir']
        );
        $services = new Services(
            $labour,
            $files,
            $payments,
            $company,
            new UserService($db, $kms, $passwords, $fields, $audit),
            new DashboardService($db, $fields, $payments),
            new ReportService(
                $db, $fields, $audit, $company,
                (string) $config['storage_dir']
            ),
            $export = new ExportService($db, $fields, $passwords, $audit),
            new ImportService(
                $db, $kms, $fields, $index, $passwords, $audit,
                $export, (string) $config['storage_dir']
            ),
            new BackupService(
                $db, $export, $audit,
                (string) ($config['backup_dir']
                    ?? dirname((string) $config['storage_dir'])
                        . '/backups')
            )
        );
        $dispatcher = new Dispatcher();
        foreach ([
            new \Mrs\Handlers\AuthWhoami(),
            new \Mrs\Handlers\AuthReauth(),
            new \Mrs\Handlers\LabourCreate(),
            new \Mrs\Handlers\LabourGet(),
            new \Mrs\Handlers\LabourUpdate(),
            new \Mrs\Handlers\LabourList(),
            new \Mrs\Handlers\LabourArchive(),
            new \Mrs\Handlers\LabourDelete(),
            new \Mrs\Handlers\FileUploadBegin(),
            new \Mrs\Handlers\FileUploadEnd(),
            new \Mrs\Handlers\FileUploadAbort(),
            new \Mrs\Handlers\FileList(),
            new \Mrs\Handlers\FileDownload(),
            new \Mrs\Handlers\FileDelete(),
            new \Mrs\Handlers\PaymentCreate(),
            new \Mrs\Handlers\PaymentList(),
            new \Mrs\Handlers\PaymentVoid(),
            new \Mrs\Handlers\PaymentGet(),
            new \Mrs\Handlers\PaymentUpdate(),
            new \Mrs\Handlers\PaymentDelete(),
            new \Mrs\Handlers\PaymentFinance(),
            new \Mrs\Handlers\LabourSearch(),
            new \Mrs\Handlers\CompanyList(),
            new \Mrs\Handlers\CompanyGet(),
            new \Mrs\Handlers\CompanyCreate(),
            new \Mrs\Handlers\CompanyUpdate(),
            new \Mrs\Handlers\CompanyArchive(),
            new \Mrs\Handlers\CompanyDelete(),
            new \Mrs\Handlers\DashboardStats(),
            new \Mrs\Handlers\UserCreate(),
            new \Mrs\Handlers\UserList(),
            new \Mrs\Handlers\UserDisable(),
            new \Mrs\Handlers\UserReset(),
            new \Mrs\Handlers\AuditList(),
            new \Mrs\Handlers\ReportGenerate(),
            new \Mrs\Handlers\SettingsExportStatus(),
            new \Mrs\Handlers\SettingsExportPassword(),
            new \Mrs\Handlers\SettingsExportSql(),
            new \Mrs\Handlers\SettingsImportSql(),
            new \Mrs\Handlers\SettingsBackupStatus(),
            new \Mrs\Handlers\SettingsBackupCreate(),
            new \Mrs\Handlers\SettingsBackupDownload(),
            new \Mrs\Handlers\SettingsBackupDelete(),
            new \Mrs\Handlers\SettingsBackupCronToken(),
        ] as $handler) {
            $dispatcher->register($handler::ACTION, [$handler, 'handle']);
        }
        return [
            'auth' => $auth,
            'audit' => $audit,
            'services' => $services,
            'dispatcher' => $dispatcher,
        ];
    }
}
