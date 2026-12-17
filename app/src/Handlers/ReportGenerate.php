<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Domain\ReportService;
use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

/**
 * Printable reports. The RBAC map grants every role (viewer may
 * print the labour list); ReportService narrows by kind and role:
 * payment reports are finance-roles only and viewer labour lists
 * carry no payment figures at all.
 */
final class ReportGenerate
{
    public const ACTION = 'report.generate';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'kind' => ['type' => 'enum', 'values' => ReportService::KINDS],
            'company_id' => ['type' => 'id', 'nullable' => true,
                'optional' => true],
            'labour_id' => ['type' => 'id', 'nullable' => true,
                'optional' => true],
            'date_from' => ['type' => 'date', 'nullable' => true,
                'optional' => true],
            'date_to' => ['type' => 'date', 'nullable' => true,
                'optional' => true],
        ])->validate($raw);
        $report = $ctx->services->reports->generate(
            $in['kind'],
            $in['company_id'] ?? null,
            $in['labour_id'] ?? null,
            $in['date_from'] ?? null,
            $in['date_to'] ?? null,
            $ctx->role(),
            $ctx->userId(),
            $ctx->ip
        );
        $report['generated_by'] = $ctx->session['username'] ?? null;
        return $report;
    }
}
