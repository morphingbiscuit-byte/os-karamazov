<?php

/*
 * Copyright (C) 2026 Karamazov NGFW Contributors
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\Karamazov;

if (!class_exists(YaraValidator::class)) {
    require_once __DIR__ . '/YaraValidator.php';
}

/**
 * Portable bundle of the admin's own lists, feeds and DPI rules (schema karamazov-rules-v1).
 *
 * Pure array logic: parsing never trusts the file, and every value is still checked by the
 * model's own field masks and performValidation() before anything is saved.
 */
class RulesBundle
{
    public const SCHEMA = 'karamazov-rules-v1';
    public const MAX_BYTES = 8388608;
    public const MAX_FEEDS = 32;
    public const MAX_DPI_RULES = 1000;

    /** Bundle list key => model field under custom (yara lives under antivirus). */
    public const LISTS = [
        'ip' => 'ipBlocklist',
        'domains' => 'domainBlocklist',
        'sha256' => 'sha256Blocklist',
        'suricata' => 'suricataRules',
        'yara' => 'customYaraRules',
    ];
    public const FEED_FIELDS = ['enabled', 'name', 'url', 'type', 'description'];
    public const DPI_FIELDS = ['enabled', 'sid', 'protocol', 'pattern', 'action', 'priority', 'vlanId', 'minRisk', 'description'];

    /**
     * Decode and normalise a bundle. Unknown keys are dropped; wrong types are errors. Sections that the file does not
     * have are not in the result, so that a replace leaves them alone.
     *
     * @return array{ok: bool, errors: array<int, string>, bundle: array<string, mixed>}
     */
    public static function parse(string $raw): array
    {
        $empty = ['lists' => []];
        if (strlen($raw) > self::MAX_BYTES) {
            return ['ok' => false, 'errors' => ['The file is larger than 8 MiB.'], 'bundle' => $empty];
        }
        $data = json_decode($raw, true, 16);
        if (!is_array($data)) {
            return ['ok' => false, 'errors' => ['The file is not valid JSON.'], 'bundle' => $empty];
        }
        if (($data['schema'] ?? null) !== self::SCHEMA) {
            return ['ok' => false, 'errors' => ['This is not a Karamazov rules file (' . self::SCHEMA . ').'], 'bundle' => $empty];
        }
        $errors = [];
        $bundle = $empty;

        $lists = $data['lists'] ?? [];
        if (!is_array($lists)) {
            $errors[] = 'lists must be an object.';
            $lists = [];
        }
        foreach (array_keys(self::LISTS) as $key) {
            if (!array_key_exists($key, $lists)) {
                continue;
            }
            if (!is_string($lists[$key])) {
                $errors[] = "lists.$key must be text.";
                continue;
            }
            $bundle['lists'][$key] = str_replace("\r", '', $lists[$key]);
        }

        foreach (['feeds' => [self::FEED_FIELDS, self::MAX_FEEDS], 'dpiRules' => [self::DPI_FIELDS, self::MAX_DPI_RULES]] as $section => [$fields, $max]) {
            if (!array_key_exists($section, $data)) {
                continue;
            }
            $rows = $data[$section];
            if (!is_array($rows) || ($rows !== [] && array_keys($rows) !== range(0, count($rows) - 1))) {
                $errors[] = "$section must be a list.";
                continue;
            }
            if (count($rows) > $max) {
                $errors[] = "$section has more than $max entries.";
                continue;
            }
            $bundle[$section] = [];
            foreach ($rows as $i => $row) {
                if (!is_array($row)) {
                    $errors[] = "$section[$i] must be an object.";
                    continue;
                }
                $clean = [];
                foreach ($fields as $field) {
                    if (!array_key_exists($field, $row)) {
                        continue;
                    }
                    $value = $row[$field];
                    if (is_bool($value)) {
                        $value = $value ? '1' : '0';
                    }
                    if (!is_scalar($value)) {
                        $errors[] = "$section[$i].$field must be a single value.";
                        continue 2;
                    }
                    $clean[$field] = (string)$value;
                }
                $bundle[$section][] = $clean;
            }
        }
        return ['ok' => $errors === [], 'errors' => $errors, 'bundle' => $bundle];
    }

    /**
     * Append the incoming lines that are not already present (comments and blanks kept from both).
     */
    public static function mergeText(string $current, string $incoming): string
    {
        $current = str_replace("\r", '', $current);
        $seen = [];
        foreach (explode("\n", $current) as $line) {
            $seen[trim($line)] = true;
        }
        $add = [];
        foreach (explode("\n", str_replace("\r", '', $incoming)) as $line) {
            $key = trim($line);
            if ($key === '' || isset($seen[$key])) {
                continue;
            }
            $seen[$key] = true;
            $add[] = $line;
        }
        if ($add === []) {
            return $current;
        }
        $base = rtrim($current, "\n");
        return ($base === '' ? '' : $base . "\n") . implode("\n", $add) . "\n";
    }

    /**
     * Append the incoming YARA rules whose name is not already there, each as a whole.
     */
    public static function mergeYara(string $current, string $incoming): string
    {
        $current = str_replace("\r", '', $current);
        $have = YaraValidator::split($current);
        $new = YaraValidator::split(str_replace("\r", '', $incoming));
        if ($have['rest'] !== '' || $new['rest'] !== '') {
            return rtrim($current, "\n") . "\n" . $incoming; // for the check to refuse, instead of leaving something out
        }
        $add = array_diff_key($new['rules'], $have['rules']);
        if ($add === []) {
            return $current;
        }
        $imports = array_map(fn($name) => "import \"$name\"", array_diff($new['imports'], $have['imports']));
        return implode("\n", array_filter([...$imports, rtrim($current, "\n"), ...$add], 'strlen')) . "\n";
    }

    /**
     * Keep the incoming rows whose key (case-insensitive) is not in $existingKeys.
     *
     * @param array<int, array<string, string>> $rows
     * @param array<int, string> $existingKeys
     * @return array{add: array<int, array<string, string>>, skipped: int}
     */
    public static function newRows(array $rows, array $existingKeys, string $key): array
    {
        $seen = array_fill_keys(array_map('strtolower', $existingKeys), true);
        $add = [];
        $skipped = 0;
        foreach ($rows as $row) {
            $k = strtolower(trim($row[$key] ?? ''));
            if ($k === '' || isset($seen[$k])) {
                $skipped++;
                continue;
            }
            $seen[$k] = true;
            $add[] = $row;
        }
        return ['add' => $add, 'skipped' => $skipped];
    }
}
