<?php
declare(strict_types=1);

namespace Mrs\Validation;

use Mrs\Crypto\BlindIndex;
use RuntimeException;

final class ValidationException extends RuntimeException
{
}

/**
 * Handler input schemas (SPEC 10). Unknown fields are rejected, types are
 * checked before formats, and values are returned normalised:
 * passport/EID stripped+uppercased, amount as integer fils, country as
 * ISO 3166 alpha-2, dates as YYYY-MM-DD strings.
 *
 * Field spec: ['type' => 'name'|'country'|'passport'|'eid'|'site'|
 *   'amount'|'date'|'description'|'search'|'id'|'enum'|'string'|'int'|
 *   'bool'|'username'|'password'|'totp'|'phone'|'title',
 *   'nullable' => bool, 'optional' => bool, 'values' => list (enum),
 *   'min'/'max' => int bounds for string/int]
 */
final class Schema
{
    /** @param array<string, array<string, mixed>> $fields */
    private function __construct(private array $fields)
    {
    }

    /** @param array<string, array<string, mixed>> $fields */
    public static function make(array $fields): self
    {
        return new self($fields);
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed> normalised values
     * @throws ValidationException generic; field name only, never the value
     */
    public function validate(array $raw): array
    {
        foreach (array_keys($raw) as $key) {
            if (!isset($this->fields[$key])) {
                throw new ValidationException('E_VALIDATION:' . $key);
            }
        }
        $out = [];
        foreach ($this->fields as $name => $spec) {
            if (!array_key_exists($name, $raw)) {
                if (($spec['optional'] ?? false) === true) {
                    continue;
                }
                throw new ValidationException('E_VALIDATION:' . $name);
            }
            $value = $raw[$name];
            if ($value === null) {
                if (($spec['nullable'] ?? false) === true) {
                    $out[$name] = null;
                    continue;
                }
                throw new ValidationException('E_VALIDATION:' . $name);
            }
            $out[$name] = self::validateField($name, $spec, $value);
        }
        return $out;
    }

    /** @param array<string, mixed> $spec */
    private static function validateField(string $name, array $spec, mixed $value): mixed
    {
        $type = (string) ($spec['type'] ?? 'string');
        $fail = static fn (): ValidationException =>
            new ValidationException('E_VALIDATION:' . $name);

        switch ($type) {
            case 'bool':
                if (!is_bool($value)) {
                    throw $fail();
                }
                return $value;
            case 'int':
                if (!is_int($value)) {
                    throw $fail();
                }
                if (isset($spec['min']) && $value < (int) $spec['min']) {
                    throw $fail();
                }
                if (isset($spec['max']) && $value > (int) $spec['max']) {
                    throw $fail();
                }
                return $value;
            case 'enum':
                if (!is_string($value)
                    || !in_array($value, $spec['values'] ?? [], true)) {
                    throw $fail();
                }
                return $value;
            case 'id':
                if (!is_string($value)
                    || preg_match('/^[0-9a-f]{32}$/', $value) !== 1) {
                    throw $fail();
                }
                return $value;
        }

        if (!is_string($value)) {
            throw $fail();
        }
        if (preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $value) === 1) {
            throw $fail();
        }

        switch ($type) {
            case 'name':
                $v = trim(preg_replace('/\s+/u', ' ', $value) ?? '');
                if (mb_strlen($v) < 2 || mb_strlen($v) > 100
                    || preg_match("/^[\p{L}\p{M} .'-]+$/u", $v) !== 1) {
                    throw $fail();
                }
                return $v;
            case 'country':
                $v = strtoupper(trim($value));
                if (!in_array($v, self::countries(), true)) {
                    throw $fail();
                }
                return $v;
            case 'passport':
                $v = BlindIndex::normalizeId($value);
                if (preg_match('/^[A-Z0-9]{5,20}$/', $v) !== 1) {
                    throw $fail();
                }
                return $v;
            case 'eid':
                $v = BlindIndex::normalizeId($value);
                if (preg_match('/^784[0-9]{12}$/', $v) !== 1) {
                    throw $fail();
                }
                return $v;
            case 'site':
                $v = trim($value);
                if (mb_strlen($v) < 2 || mb_strlen($v) > 100
                    || preg_match('/^[\p{L}\p{N} .,\/&()-]+$/u', $v) !== 1) {
                    throw $fail();
                }
                return $v;
            case 'amount':
                if (preg_match('/^\d{1,7}(\.\d{1,2})?$/', $value) !== 1) {
                    throw $fail();
                }
                [$whole, $frac] = array_pad(explode('.', $value, 2), 2, '0');
                $fils = ((int) $whole * 100) + (int) str_pad($frac, 2, '0');
                if ($fils <= 0) {
                    throw $fail();
                }
                return $fils;
            case 'date':
                if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $value) !== 1) {
                    throw $fail();
                }
                [$y, $m, $d] = array_map('intval', explode('-', $value));
                if (!checkdate($m, $d, $y)) {
                    throw $fail();
                }
                if ($value > date('Y-m-d', time() + 86400)) {
                    throw $fail();
                }
                return $value;
            case 'description':
                if (mb_strlen($value) < 1 || mb_strlen($value) > 500) {
                    throw $fail();
                }
                return $value;
            case 'search':
                $v = trim(preg_replace('/\s+/u', ' ', $value) ?? '');
                if (mb_strlen($v) < 2 || mb_strlen($v) > 100
                    || count(explode(' ', $v)) > 5) {
                    throw $fail();
                }
                return $v;
            case 'username':
                if (preg_match('/^[a-z0-9._-]{3,40}$/', $value) !== 1) {
                    throw $fail();
                }
                return $value;
            case 'password':
                if (mb_strlen($value) < 1 || mb_strlen($value) > 1024) {
                    throw $fail();
                }
                return $value;
            case 'phone':
                $v = BlindIndex::normalizePhone($value);
                if (preg_match('/^\+?[0-9]{7,15}$/', $v) !== 1) {
                    throw $fail();
                }
                return $v;
            case 'title':
                $v = trim(preg_replace('/\s+/u', ' ', $value) ?? '');
                if (mb_strlen($v) < 1 || mb_strlen($v) > 120) {
                    throw $fail();
                }
                return $v;
            case 'totp':
                if (preg_match('/^[0-9]{6}$/', $value) !== 1) {
                    throw $fail();
                }
                return $value;
            case 'string':
                $min = (int) ($spec['min'] ?? 0);
                $max = (int) ($spec['max'] ?? 10000);
                if (mb_strlen($value) < $min || mb_strlen($value) > $max) {
                    throw $fail();
                }
                return $value;
            default:
                throw $fail();
        }
    }

    /** @return list<string> ISO 3166-1 alpha-2 codes */
    public static function countries(): array
    {
        static $list = null;
        if ($list === null) {
            $list = explode(' ', 'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ '
                . 'BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ '
                . 'CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ '
                . 'DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE '
                . 'GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU '
                . 'ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP '
                . 'KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG '
                . 'MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF '
                . 'NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT '
                . 'PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN '
                . 'SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT '
                . 'TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA '
                . 'ZM ZW');
        }
        return $list;
    }
}
