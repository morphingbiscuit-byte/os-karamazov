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

namespace OPNsense\Firewall\DynamicAliases;

/**
 * Expose Karamazov NGFW dynamic pf tables to OPNsense Firewall -> Aliases.
 */
class KaramazovAliases
{
    /**
     * Collect Karamazov external/dynamic pf table aliases cleanly and fast.
     *
     * @return array<string, array<string, mixed>>
     */
    public function collect()
    {
        return [
            'karamazov_ban' => [
                'name' => 'karamazov_ban',
                'type' => 'external',
                'descr' => gettext('Karamazov NGFW active enforcement ban table'),
                'content' => [],
            ],
            'karamazov_feed_ban' => [
                'name' => 'karamazov_feed_ban',
                'type' => 'external',
                'descr' => gettext('Karamazov NGFW threat intelligence feed blocklist'),
                'content' => [],
            ],
            'karamazov_custom_ban' => [
                'name' => 'karamazov_custom_ban',
                'type' => 'external',
                'descr' => gettext('Karamazov NGFW custom blocklist (Rules page)'),
                'content' => [],
            ],
            'karamazov_allowlist' => [
                'name' => 'karamazov_allowlist',
                'type' => 'external',
                'descr' => gettext('Karamazov NGFW anti-lockout protected allowlist'),
                'content' => [],
            ],
        ];
    }
}
