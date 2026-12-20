<?php
declare(strict_types=1);

namespace Mrs\Domain;

/** Service container passed to handlers via Context. */
final class Services
{
    public function __construct(
        public LabourService $labour,
        public FileService $files,
        public ?PaymentService $payments = null,
        public ?CompanyService $company = null,
        public ?UserService $users = null,
        public ?DashboardService $dashboard = null,
        public ?ReportService $reports = null,
        public ?ExportService $export = null,
        public ?ImportService $import = null,
        public ?BackupService $backups = null,
    ) {
    }
}
