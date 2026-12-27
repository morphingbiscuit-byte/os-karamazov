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

/**
 * State-machine lexer and security validator for custom YARA rule text.
 */
class YaraValidator
{
    public const MAX_YARA_BYTES = 65536;
    public const ALLOWED_YARA_IMPORTS = ['pe', 'elf', 'hash', 'math'];

    /**
     * Check whether a regex body contains nested quantifiers or quantified alternations (ReDoS).
     */
    private static function hasNestedQuantifier(string $rxBody): bool
    {
        $len = strlen($rxBody);
        $inClass = false;
        $escaped = false;
        /** @var list<bool> $groupHasQuantOrAlt */
        $groupHasQuantOrAlt = [];

        for ($i = 0; $i < $len; $i++) {
            $ch = $rxBody[$i];
            if ($escaped) {
                $escaped = false;
                continue;
            }
            if ($ch === '\\') {
                $escaped = true;
                continue;
            }
            if ($inClass) {
                if ($ch === ']') {
                    $inClass = false;
                }
                continue;
            }
            if ($ch === '[') {
                $inClass = true;
                continue;
            }
            if ($ch === '(') {
                $groupHasQuantOrAlt[] = false;
                continue;
            }
            if ($ch === ')') {
                $innerQuantOrAlt = !empty($groupHasQuantOrAlt) ? array_pop($groupHasQuantOrAlt) : false;
                $j = $i + 1;
                while ($j < $len && ($rxBody[$j] === ' ' || $rxBody[$j] === "\t")) {
                    $j++;
                }
                $hasOuterQuant = false;
                if ($j < $len) {
                    $nextCh = $rxBody[$j];
                    if ($nextCh === '*' || $nextCh === '+') {
                        $hasOuterQuant = true;
                    } elseif ($nextCh === '{' && preg_match('/^\{\s*\d*\s*,\s*\d*\s*\}/', substr($rxBody, $j)) === 1) {
                        $hasOuterQuant = true;
                    }
                }
                if ($innerQuantOrAlt && $hasOuterQuant) {
                    return true;
                }
                if (($innerQuantOrAlt || $hasOuterQuant) && !empty($groupHasQuantOrAlt)) {
                    $groupHasQuantOrAlt[count($groupHasQuantOrAlt) - 1] = true;
                }
                continue;
            }
            if ($ch === '?' && $i > 0 && $rxBody[$i - 1] === '(') {
                // Group prefix modifier like (?:, (?i:, (?=, (?! is not a quantifier.
                continue;
            }
            if (($ch === '*' || $ch === '+' || $ch === '?' || $ch === '|') && !empty($groupHasQuantOrAlt)) {
                $groupHasQuantOrAlt[count($groupHasQuantOrAlt) - 1] = true;
                continue;
            }
            if (
                $ch === '{' &&
                !empty($groupHasQuantOrAlt) &&
                preg_match('/^\{\s*\d*\s*,\s*\d*\s*\}/', substr($rxBody, $i)) === 1
            ) {
                $groupHasQuantOrAlt[count($groupHasQuantOrAlt) - 1] = true;
            }
        }

        return false;
    }

    /**
     * Lex YARA source with a state machine tracking strings, regexes, and comments.
     *
     * @return array<string, mixed>
     */
    private static function lexSource(string $source): array
    {
        $len = strlen($source);
        $codeNoLiterals = '';
        $codeNoComments = '';
        $inLineComment = false;
        $inBlockComment = false;
        $inString = false;
        $inRegex = false;
        $escaped = false;
        $openBraces = 0;
        $closeBraces = 0;
        $curToken = '';
        $isImportString = false;
        /** @var list<string> $imports */
        $imports = [];
        /** @var list<string> $regexes */
        $regexes = [];
        $syntaxError = null;

        for ($i = 0; $i < $len; $i++) {
            $ch = $source[$i];
            $nxt = ($i + 1 < $len) ? $source[$i + 1] : '';

            if ($inLineComment) {
                if ($ch === "\n") {
                    $inLineComment = false;
                    $codeNoLiterals .= "\n";
                    $codeNoComments .= "\n";
                } else {
                    $codeNoLiterals .= ' ';
                    $codeNoComments .= ' ';
                }
                continue;
            }

            if ($inBlockComment) {
                if ($ch === '*' && $nxt === '/') {
                    $inBlockComment = false;
                    $codeNoLiterals .= '  ';
                    $codeNoComments .= '  ';
                    $i++;
                    continue;
                }
                $blank = ($ch === "\n") ? "\n" : ' ';
                $codeNoLiterals .= $blank;
                $codeNoComments .= $blank;
                continue;
            }

            if ($inString) {
                $codeNoComments .= $ch;
                if ($escaped) {
                    $curToken .= '\\' . $ch;
                    $escaped = false;
                    $codeNoLiterals .= ' ';
                    continue;
                }
                if ($ch === '\\') {
                    $escaped = true;
                    $codeNoLiterals .= ' ';
                    continue;
                }
                if ($ch === '"') {
                    $inString = false;
                    $codeNoLiterals .= '"';
                    if ($isImportString) {
                        $imports[] = stripcslashes($curToken);
                    }
                    $curToken = '';
                    $isImportString = false;
                    continue;
                }
                $curToken .= $ch;
                $codeNoLiterals .= ($ch === "\n") ? "\n" : ' ';
                continue;
            }

            if ($inRegex) {
                $codeNoComments .= $ch;
                if ($escaped) {
                    $curToken .= '\\' . $ch;
                    $escaped = false;
                    $codeNoLiterals .= ' ';
                    continue;
                }
                if ($ch === '\\') {
                    $escaped = true;
                    $codeNoLiterals .= ' ';
                    continue;
                }
                if ($ch === "\n" || $ch === "\r") {
                    $inRegex = false;
                    $syntaxError = gettext('Unterminated or multiline YARA regex literal.');
                    $codeNoLiterals .= $ch;
                    $curToken = '';
                    continue;
                }
                if ($ch === '/') {
                    $inRegex = false;
                    $regexes[] = $curToken;
                    $curToken = '';
                    $codeNoLiterals .= '/';
                    continue;
                }
                $curToken .= $ch;
                $codeNoLiterals .= ' ';
                continue;
            }

            if ($ch === '/' && $nxt === '/') {
                $inLineComment = true;
                $codeNoLiterals .= '  ';
                $codeNoComments .= '  ';
                $i++;
                continue;
            }

            if ($ch === '/' && $nxt === '*') {
                $inBlockComment = true;
                $codeNoLiterals .= '  ';
                $codeNoComments .= '  ';
                $i++;
                continue;
            }

            if ($ch === '"') {
                $inString = true;
                $escaped = false;
                $curToken = '';
                $isImportString = preg_match('/(?:^|[^A-Za-z0-9_])import\s*$/', $codeNoLiterals) === 1;
                $codeNoLiterals .= '"';
                $codeNoComments .= '"';
                continue;
            }

            if ($ch === '/') {
                $trimmedBefore = rtrim($codeNoLiterals);
                $lastChar = ($trimmedBefore === '') ? '' : $trimmedBefore[strlen($trimmedBefore) - 1];
                $isRegexStart = (
                    $lastChar === '' ||
                    $lastChar === '=' ||
                    $lastChar === '(' ||
                    $lastChar === ',' ||
                    $lastChar === ':' ||
                    preg_match('/(?:^|[^A-Za-z0-9_$])matches$/i', $trimmedBefore) === 1
                );
                if ($isRegexStart) {
                    $inRegex = true;
                    $escaped = false;
                    $curToken = '';
                }
                $codeNoLiterals .= '/';
                $codeNoComments .= '/';
                continue;
            }

            if ($ch === '{') {
                $openBraces++;
            } elseif ($ch === '}') {
                $closeBraces++;
            }
            $codeNoLiterals .= $ch;
            $codeNoComments .= $ch;
        }

        if ($syntaxError === null) {
            if ($inBlockComment) {
                $syntaxError = gettext('Unterminated block comment in YARA rules.');
            } elseif ($inString) {
                $syntaxError = gettext('Unterminated string literal in YARA rules.');
            } elseif ($inRegex) {
                $syntaxError = gettext('Unterminated regex literal in YARA rules.');
            }
        }

        return [
            'codeNoLiterals' => $codeNoLiterals,
            'codeNoComments' => $codeNoComments,
            'openBraces' => $openBraces,
            'closeBraces' => $closeBraces,
            'imports' => $imports,
            'regexes' => $regexes,
            'syntaxError' => $syntaxError,
        ];
    }

    /**
     * Take the source apart: the text of each rule by its name, the imports, and what is neither (without comments).
     *
     * @return array{rules: array<string, string>, imports: array<int, string>, rest: string}
     */
    public static function split(string $source): array
    {
        $lexed = self::lexSource($source);
        $code = $lexed['codeNoLiterals']; // as long as the source, so positions are the same
        $rules = [];
        $rest = '';
        $pos = 0;
        $header = '/\b(?:(?:global|private)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^{}]*)?\{/';
        while (preg_match($header, $code, $m, PREG_OFFSET_CAPTURE, $pos) === 1) {
            $start = $m[0][1];
            $end = $start + strlen($m[0][0]);
            for ($depth = 1; $depth > 0 && $end < strlen($code); $end++) {
                $depth += ($code[$end] === '{') - ($code[$end] === '}');
            }
            $between = substr($code, $pos, $start - $pos);
            $text = substr($source, $start, $end - $start);
            $name = $m[1][0];
            if ($depth > 0 || isset($rules[$name])) {
                $between .= $text;
            } else {
                $rules[$name] = $text;
            }
            $rest .= $between;
            $pos = $end;
        }
        $rest .= substr($code, $pos);
        $rest = trim(preg_replace('/(?<![A-Za-z0-9_])import\s*"[^"]*"/', '', $rest));
        return ['rules' => $rules, 'imports' => array_values(array_unique($lexed['imports'])), 'rest' => $rest];
    }

    /**
     * Validate custom YARA rules for size, structure, safety, and anchoring guards.
     *
     * @return array<string, mixed>
     */
    public static function validate(string $source): array
    {
        $errors = [];
        $bytes = strlen($source);
        if ($bytes === 0 || trim($source) === '') {
            return [
                'ok' => false,
                'rule_count' => 0,
                'rules' => [],
                'errors' => [gettext('Custom YARA rule text must not be empty.')],
            ];
        }
        if ($bytes > self::MAX_YARA_BYTES) {
            return [
                'ok' => false,
                'rule_count' => 0,
                'rules' => [],
                'errors' => [gettext('Custom YARA rules exceed the 64 KiB (65536 byte) limit.')],
            ];
        }
        if (preg_match('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/', $source) === 1) {
            $errors[] = gettext('Control characters are not allowed in custom YARA rules.');
        }

        $lexed = self::lexSource($source);
        if ($lexed['syntaxError'] !== null) {
            $errors[] = $lexed['syntaxError'];
        }

        $codeNoLiterals = $lexed['codeNoLiterals'];
        $codeNoComments = $lexed['codeNoComments'];

        // Reject shell, Lua, or disallowed external module constructs outside strings/comments/regexes.
        // Negative lookbehind (?<![\$_]) ensures YARA string variables like $shell_exec or $lua_stub pass.
        if (
            preg_match('/(?<![\$_])\b(?:luajit|os\.execute|io\.popen|shell_exec)\b/i', $codeNoLiterals) === 1 ||
            preg_match('/(?:`|\$\()/', $codeNoLiterals) === 1 ||
            preg_match('/(?<![\$_])\b(?:lua|system|exec)\s*\(/i', $codeNoLiterals) === 1
        ) {
            $errors[] = gettext('Forbidden shell or Lua injection token detected in YARA source.');
        }

        if (preg_match('/(?<![A-Za-z0-9_$])include\s*"/i', $codeNoLiterals) === 1) {
            $errors[] = gettext('YARA include is not allowed: it opens other files on the firewall.');
        }

        foreach ($lexed['imports'] as $moduleName) {
            if (!in_array($moduleName, self::ALLOWED_YARA_IMPORTS, true)) {
                $errors[] = sprintf(gettext('Disallowed YARA import module: %s'), $moduleName);
            }
        }

        if ($lexed['openBraces'] === 0 || $lexed['openBraces'] !== $lexed['closeBraces']) {
            $errors[] = gettext('Unbalanced or missing YARA rule braces.');
        }

        // Inspect every /.../ regex token outside strings and comments.
        foreach ($lexed['regexes'] as $rxBody) {
            if (
                preg_match('/(?<!\\\\)\.(?:\*|\+|\{\s*0?\s*,\s*\})/', $rxBody) === 1 ||
                preg_match('/(?<!\\\\)\(\s*(?:\?:)?\s*(?<!\\\\)\.\s*\)\s*(?:\*|\+|\{\s*0?\s*,\s*\})/', $rxBody) === 1
            ) {
                $errors[] = gettext('Unbounded greedy .* or .+ regexes are forbidden in YARA rules.');
                break;
            }
            if (self::hasNestedQuantifier($rxBody)) {
                $errors[] = gettext('Nested quantifier ReDoS regexes are forbidden in YARA rules.');
                break;
            }
        }

        $rest = self::split($source)['rest'];
        if ($rest !== '' && $errors === []) {
            $errors[] = sprintf(gettext('This is not part of a YARA rule: %s'), substr(preg_replace('/\s+/', ' ', $rest), 0, 60));
        }

        // Extract and validate individual rule blocks using lexed positions.
        $ruleNames = [];
        $rulePattern = '/\b(?:global\s+|private\s+)?rule\s+([A-Za-z_][A-Za-z0-9_]{0,63})\s*(?::[^{]+)?\{/';
        if (!preg_match_all($rulePattern, $codeNoLiterals, $ruleMatches, PREG_OFFSET_CAPTURE)) {
            $errors[] = gettext('No valid YARA rule declaration found.');
        } else {
            $len = strlen($codeNoLiterals);
            foreach ($ruleMatches[1] as $idx => $nameCap) {
                $ruleName = $nameCap[0];
                if (in_array($ruleName, $ruleNames, true)) {
                    $errors[] = sprintf(gettext('Duplicate YARA rule name: %s'), $ruleName);
                    continue;
                }
                $ruleNames[] = $ruleName;

                $braceStart = strpos($codeNoLiterals, '{', $ruleMatches[0][$idx][1]);
                if ($braceStart === false) {
                    $errors[] = sprintf(gettext('Malformed block for YARA rule: %s'), $ruleName);
                    continue;
                }
                $depth = 0;
                $endPos = null;
                for ($pos = $braceStart; $pos < $len; $pos++) {
                    $ch = $codeNoLiterals[$pos];
                    if ($ch === '{') {
                        $depth++;
                    } elseif ($ch === '}') {
                        $depth--;
                        if ($depth === 0) {
                            $endPos = $pos;
                            break;
                        }
                    }
                }
                if ($endPos === null) {
                    $errors[] = sprintf(gettext('Unclosed block for YARA rule: %s'), $ruleName);
                    continue;
                }

                $bodyNoLit = substr($codeNoLiterals, $braceStart + 1, $endPos - $braceStart - 1);
                $bodyNoCom = substr($codeNoComments, $braceStart + 1, $endPos - $braceStart - 1);

                $sectionsNoLit = [];
                $sectionsNoCom = [];
                if (preg_match_all('/\b(meta|strings|condition)\s*:/', $bodyNoLit, $secMatches, PREG_OFFSET_CAPTURE)) {
                    $secCount = count($secMatches[0]);
                    for ($sIdx = 0; $sIdx < $secCount; $sIdx++) {
                        $secName = strtolower($secMatches[1][$sIdx][0]);
                        $secBodyStart = $secMatches[0][$sIdx][1] + strlen($secMatches[0][$sIdx][0]);
                        $secEnd = ($sIdx + 1 < $secCount) ? $secMatches[0][$sIdx + 1][1] : strlen($bodyNoLit);
                        $sectionsNoLit[$secName] = ($sectionsNoLit[$secName] ?? '') . substr($bodyNoLit, $secBodyStart, $secEnd - $secBodyStart);
                        $sectionsNoCom[$secName] = ($sectionsNoCom[$secName] ?? '') . substr($bodyNoCom, $secBodyStart, $secEnd - $secBodyStart);
                    }
                }

                if (!array_key_exists('condition', $sectionsNoLit)) {
                    $errors[] = sprintf(gettext('YARA rule %s is missing a condition section.'), $ruleName);
                }

                $condNoLit = $sectionsNoLit['condition'] ?? '';
                $hasGuard = (
                    preg_match('/\buint(?:8|16|32)(?:be|le)?\s*\(\s*0\s*\)/', $condNoLit) === 1 ||
                    preg_match('/\bfilesize\b/', $condNoLit) === 1 ||
                    preg_match('/\bat\s+0\b|\bin\s*\(\s*0\s*\.\./', $condNoLit) === 1
                );

                $hasAnchoredString = false;
                $stringsNoCom = $sectionsNoCom['strings'] ?? '';
                if ($stringsNoCom !== '') {
                    if (preg_match_all('/"((?:\\\\.|[^"\\\\])*)"/', $stringsNoCom, $strMatches)) {
                        foreach ($strMatches[1] as $lit) {
                            $unescaped = stripcslashes($lit);
                            if (strlen($unescaped) >= 4) {
                                $hasAnchoredString = true;
                                break;
                            }
                        }
                    }
                    if (!$hasAnchoredString && preg_match_all('/\{\s*([0-9A-Fa-f\s?]{8,})\s*\}/', $stringsNoCom, $hexMatches)) {
                        foreach ($hexMatches[1] as $hexBody) {
                            $hexBytes = preg_replace('/[^0-9A-Fa-f]/', '', $hexBody);
                            if (strlen((string)$hexBytes) >= 8) {
                                $hasAnchoredString = true;
                                break;
                            }
                        }
                    }
                }

                if (!$hasGuard && !$hasAnchoredString) {
                    $errors[] = sprintf(
                        gettext('YARA rule %s must include a file-magic/filesize/offset guard or a >= 4-byte literal string.'),
                        $ruleName
                    );
                }
            }
        }

        return [
            'ok' => empty($errors),
            'rule_count' => count($ruleNames),
            'rules' => $ruleNames,
            'errors' => $errors,
        ];
    }
}
