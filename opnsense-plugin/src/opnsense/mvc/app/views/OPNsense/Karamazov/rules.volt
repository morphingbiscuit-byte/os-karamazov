{#
 # Copyright (C) 2026 Karamazov NGFW Contributors
 # All rights reserved.
 #}

{{ partial("OPNsense/Karamazov/karamazov_styles") }}

<div class="karamazov-page" data-karamazov-page="rules">
    <div id="karamazov-status-banner" class="alert alert-info hidden" role="status"></div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <h2>{{ lang._('Your rules and lists') }}</h2>
            <p class="text-muted">{{ lang._('Add your own block lists, rules and feeds. Each one is used by the stage that fits it: addresses by the firewall, domains by the DNS and TLS checks, hashes by file scanning, Suricata rules by the IDS. Every line is checked on Apply; bad lines are skipped and listed, and protected networks are never blocked.') }}</p>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="karamazov-head">
                <div>
                    <h3>{{ lang._('Lists') }}</h3>
                    <p class="text-muted">{{ lang._('Paste entries, or import a text file to add its lines to a list.') }}</p>
                </div>
                <div class="karamazov-head-tools karamazov-list-tools">
                    <label class="sr-only" for="karamazov-list-pick">{{ lang._('List') }}</label>
                    <select id="karamazov-list-pick" class="form-control input-sm">
                        <option value="karamazov.custom.ipBlocklist">{{ lang._('Blocked IP addresses') }}</option>
                        <option value="karamazov.custom.domainBlocklist">{{ lang._('Blocked domains') }}</option>
                        <option value="karamazov.custom.sha256Blocklist">{{ lang._('Blocked file hashes') }}</option>
                        <option value="karamazov.custom.suricataRules">{{ lang._('IDS/IPS rules') }}</option>
                    </select>
                    <input type="file" id="karamazov-list-file" class="hidden" accept=".txt,.list,.rules,.csv,text/plain">
                    <button type="button" class="btn btn-default btn-sm" id="btn-list-import">
                        <span class="fa fa-upload"></span> {{ lang._('Import file') }}
                    </button>
                    <button type="button" class="btn btn-default btn-sm" id="btn-list-download">
                        <span class="fa fa-download"></span> {{ lang._('Download') }}
                    </button>
                </div>
            </div>
        </div>
        {{ partial("layout_partials/base_form", ['fields': rulesForm, 'id': 'frm_rules']) }}
        <div class="content-box-main">
            <div class="karamazov-actions-row" style="margin-top: 0">
                <button class="btn btn-primary" id="btn-apply-rules" type="button">
                    <span class="fa fa-check"></span> {{ lang._('Save and apply') }}
                </button>
                <button class="btn btn-default" id="btn-save-rules" type="button">
                    <span class="fa fa-save"></span> {{ lang._('Save only') }}
                </button>
                <button class="btn btn-default" id="btn-check-rules" type="button">
                    <span class="fa fa-list-alt"></span> {{ lang._('Save and check') }}
                </button>
            </div>
            <div id="karamazov-rules-check" class="hidden __mt" role="status"></div>
            <p class="karamazov-hint __mt">{{ lang._('Custom YARA rules are on the File scanning page.') }}</p>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <h3>{{ lang._('Your feeds') }}</h3>
            <p class="text-muted">{{ lang._('Lists you host or subscribe to. They download with the built-in feeds, over HTTPS only, every few hours or with Update feeds on the Policy page.') }}</p>
            <div class="table-responsive">
            <table id="grid-custom-feeds"
                   class="table table-condensed table-hover table-striped table-responsive"
                   data-editDialog="DialogCustomFeed">
                <thead>
                    <tr>
                        <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                        <th data-column-id="enabled" data-width="5em" data-type="string" data-formatter="rowtoggle">{{ lang._('On') }}</th>
                        <th data-column-id="name" data-type="string" data-formatter="karamazovSafeText">{{ lang._('Name') }}</th>
                        <th data-column-id="type" data-width="10em" data-type="string" data-formatter="karamazovSafeText">{{ lang._('Contains') }}</th>
                        <th data-column-id="url" data-type="string" data-formatter="karamazovSafeText">{{ lang._('Address') }}</th>
                        <th data-column-id="description" data-type="string" data-formatter="karamazovSafeText">{{ lang._('Description') }}</th>
                        <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false"></th>
                    </tr>
                </thead>
                <tbody></tbody>
                <tfoot>
                    <tr>
                        <td></td>
                        <td>
                            <button data-action="add" type="button" class="btn btn-xs btn-primary" title="{{ lang._('Add feed') }}">
                                <span class="fa fa-plus"></span>
                            </button>
                            <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default" title="{{ lang._('Delete selected') }}">
                                <span class="fa fa-trash-o"></span>
                            </button>
                        </td>
                    </tr>
                </tfoot>
            </table>
            </div>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <h3>{{ lang._('Move rules between firewalls') }}</h3>
            <p class="text-muted">{{ lang._('One file holds your lists, custom YARA rules, feeds and application rules. Merge adds what is new; Replace swaps everything the file contains. Nothing is saved unless the whole file passes the checks. Apply afterwards.') }}</p>
            <div class="karamazov-actions-row">
                <button type="button" class="btn btn-default" id="btn-bundle-export">
                    <span class="fa fa-download"></span> {{ lang._('Export rules file') }}
                </button>
                <label class="sr-only" for="karamazov-bundle-mode">{{ lang._('Import mode') }}</label>
                <select id="karamazov-bundle-mode" class="form-control karamazov-inline-select">
                    <option value="merge">{{ lang._('Merge') }}</option>
                    <option value="replace">{{ lang._('Replace') }}</option>
                </select>
                <input type="file" id="karamazov-bundle-file" class="hidden" accept=".json,application/json">
                <button type="button" class="btn btn-default" id="btn-bundle-import">
                    <span class="fa fa-upload"></span> {{ lang._('Import rules file') }}
                </button>
            </div>
        </div>
    </div>

    {{ partial("layout_partials/base_dialog", ['fields': formDialogCustomFeed, 'id': 'DialogCustomFeed', 'label': lang._('Edit feed')]) }}
</div>

<script src="{{ cache_safe('/ui/js/karamazov/karamazov-ui.js') }}"></script>
