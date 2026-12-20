<?php
declare(strict_types=1);

namespace Mrs\Crypto;

/**
 * Blind indexes for exact search (SPEC 7.3).
 * idx = HMAC-SHA256(K_index, normalize(value)), 32 raw bytes.
 *
 * Normalisation: NFKC (via intl when present; production requires ext-intl,
 * see composer.json), trim, collapse whitespace, uppercase, and Latin
 * diacritic folding so "José" and "JOSE" match (SPEC 16.2). IDs also strip
 * spaces and dashes. Only exact matches are possible, by design.
 */
final class BlindIndex
{
    public function __construct(private Kms $kms)
    {
    }

    public static function normalizeText(string $value): string
    {
        if (class_exists('Normalizer')) {
            $nfkc = \Normalizer::normalize($value, \Normalizer::FORM_KC);
            if (is_string($nfkc)) {
                $value = $nfkc;
            }
        }
        $value = self::foldDiacritics($value);
        $value = preg_replace('/\s+/u', ' ', trim($value)) ?? '';
        return mb_strtoupper($value, 'UTF-8');
    }

    public static function normalizeId(string $value): string
    {
        $value = str_replace([' ', '-'], '', trim($value));
        return mb_strtoupper($value, 'UTF-8');
    }

    /** Phone normalisation: keep leading +, digits only otherwise. */
    public static function normalizePhone(string $value): string
    {
        $v = trim($value);
        if (str_starts_with($v, '00')) {
            $v = '+' . substr($v, 2);
        }
        $plus = str_starts_with($v, '+') ? '+' : '';
        return $plus . preg_replace('/[^0-9]/', '', $v);
    }

    public function indexPhone(string $value, ?int $keyVersion = null): string
    {
        return hash_hmac(
            'sha256',
            self::normalizePhone($value),
            $this->kms->purposeKey('index', $keyVersion),
            true
        );
    }

    public function indexText(string $value, ?int $keyVersion = null): string
    {
        return hash_hmac(
            'sha256',
            self::normalizeText($value),
            $this->kms->purposeKey('index', $keyVersion),
            true
        );
    }

    public function indexId(string $value, ?int $keyVersion = null): string
    {
        return hash_hmac(
            'sha256',
            self::normalizeId($value),
            $this->kms->purposeKey('index', $keyVersion),
            true
        );
    }

    /**
     * One index per word of a name, for exact whole-word search.
     * @return list<string> raw 32-byte indexes, de-duplicated
     */
    public function nameTokenIndexes(string $fullName, ?int $keyVersion = null): array
    {
        $normalized = self::normalizeText($fullName);
        if ($normalized === '') {
            return [];
        }
        $out = [];
        foreach (explode(' ', $normalized) as $word) {
            if ($word === '') {
                continue;
            }
            $idx = hash_hmac(
                'sha256',
                $word,
                $this->kms->purposeKey('index', $keyVersion),
                true
            );
            $out[bin2hex($idx)] = $idx;
        }
        return array_values($out);
    }

    /**
     * Prefix blind indexes for live word-by-word search: every
     * prefix (min 2 chars for words, min 3 for IDs/phones) of
     * name/site/country words, passport, EID and contacts, each
     * HMACed with the same purpose key as the exact indexes.
     * Typing "ahm kha" then matches Ahmed Khan as he types,
     * without any plaintext ever reaching the database.
     * @param array<string, mixed> $in labour fields
     * @return list<string> raw 32-byte indexes, de-duplicated
     */
    public function searchTokenIndexes(array $in): array
    {
        $out = [];
        $add = static function (string $idx) use (&$out): void {
            $out[bin2hex($idx)] = $idx;
        };
        foreach (['full_name', 'site', 'country'] as $field) {
            $value = self::normalizeText((string) ($in[$field] ?? ''));
            foreach (explode(' ', $value) as $word) {
                $len = mb_strlen($word, 'UTF-8');
                for ($i = 2; $i <= $len; $i++) {
                    $add($this->indexText(
                        mb_substr($word, 0, $i, 'UTF-8')
                    ));
                }
            }
        }
        foreach (['passport', 'eid'] as $field) {
            $value = self::normalizeId((string) ($in[$field] ?? ''));
            $len = mb_strlen($value, 'UTF-8');
            for ($i = 3; $i <= $len; $i++) {
                $add($this->indexId(
                    mb_substr($value, 0, $i, 'UTF-8')
                ));
            }
        }
        foreach (['contact1', 'contact2'] as $field) {
            $digits = preg_replace(
                '/[^0-9]/', '',
                (string) ($in[$field] ?? '')
            ) ?? '';
            $len = strlen($digits);
            for ($i = 3; $i <= $len; $i++) {
                $add($this->indexPhone(substr($digits, 0, $i)));
                $add($this->indexPhone('+' . substr($digits, 0, $i)));
            }
        }
        return array_values($out);
    }

    private static function foldDiacritics(string $value): string
    {
        static $map = [
            'à'=>'a','á'=>'a','â'=>'a','ã'=>'a','ä'=>'a','å'=>'a','æ'=>'ae',
            'ç'=>'c','è'=>'e','é'=>'e','ê'=>'e','ë'=>'e','ì'=>'i','í'=>'i',
            'î'=>'i','ï'=>'i','ñ'=>'n','ò'=>'o','ó'=>'o','ô'=>'o','õ'=>'o',
            'ö'=>'o','ø'=>'o','ù'=>'u','ú'=>'u','û'=>'u','ü'=>'u','ý'=>'y',
            'ÿ'=>'y','ß'=>'ss','œ'=>'oe','š'=>'s','ž'=>'z','č'=>'c','ć'=>'c',
            'ł'=>'l','ń'=>'n','ř'=>'r','ś'=>'s','ź'=>'z','ż'=>'z','ğ'=>'g',
            'ş'=>'s','ı'=>'i','đ'=>'d','þ'=>'th','ð'=>'d',
            'À'=>'A','Á'=>'A','Â'=>'A','Ã'=>'A','Ä'=>'A','Å'=>'A','Æ'=>'AE',
            'Ç'=>'C','È'=>'E','É'=>'E','Ê'=>'E','Ë'=>'E','Ì'=>'I','Í'=>'I',
            'Î'=>'I','Ï'=>'I','Ñ'=>'N','Ò'=>'O','Ó'=>'O','Ô'=>'O','Õ'=>'O',
            'Ö'=>'O','Ø'=>'O','Ù'=>'U','Ú'=>'U','Û'=>'U','Ü'=>'U','Ý'=>'Y',
            'Œ'=>'OE','Š'=>'S','Ž'=>'Z','Č'=>'C','Ć'=>'C','Ł'=>'L','Ń'=>'N',
            'Ř'=>'R','Ś'=>'S','Ź'=>'Z','Ż'=>'Z','Ğ'=>'G','Ş'=>'S','İ'=>'I',
            'Đ'=>'D','Þ'=>'TH','Ð'=>'D',
        ];
        // Strip combining marks (decomposed accents) after folding.
        $value = strtr($value, $map);
        return preg_replace('/\p{Mn}+/u', '', $value) ?? $value;
    }
}
