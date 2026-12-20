{#
 # Copyright (C) 2026 Karamazov NGFW Contributors
 # All rights reserved.
 #}

{{ partial("OPNsense/Karamazov/karamazov_styles") }}

<div class="karamazov-page" data-karamazov-page="dpi">
    <div id="karamazov-status-banner" class="alert alert-info hidden" role="status"></div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <h2>{{ lang._('Application rules (DPI)') }}</h2>
            <p class="text-muted">{{ lang._('Deep packet inspection recognises the application behind a connection (for example Tor, BitTorrent or a remote-desktop tool) and the server name or TLS fingerprint of encrypted traffic. Add a rule to log or reset matching connections.') }}</p>
            <p class="karamazov-hint __mt">{{ lang._('Pattern examples: *.example.org matches any subdomain; a JA4 TLS fingerprint matches one kind of client program. Rule ID, priority, VLAN, minimum risk and description are hidden by default; show them from the column menu above the table.') }}</p>
            <div id="dpiChangeMessage" class="alert alert-info __mt" style="display: none;" role="alert">
                {{ lang._('You have unapplied rule changes. Click Validate and apply to load them.') }}
            </div>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="table-responsive">
            <table id="grid-dpi-rules"
                   class="table table-condensed table-hover table-striped table-responsive"
                   data-editDialog="DialogDpiRule"
                   data-editAlert="dpiChangeMessage">
                <thead>
                    <tr>
                        <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                        <th data-column-id="enabled" data-width="5em" data-type="string" data-formatter="rowtoggle">{{ lang._('On') }}</th>
                        <th data-column-id="sid" data-type="numeric" data-visible="false">{{ lang._('Rule ID') }}</th>
                        <th data-column-id="protocol" data-type="string" data-formatter="karamazovSafeText">{{ lang._('Application') }}</th>
                        <th data-column-id="pattern" data-type="string" data-formatter="karamazovSafeText">{{ lang._('Pattern') }}</th>
                        <th data-column-id="action" data-width="7em" data-type="string" data-formatter="karamazovSafeText">{{ lang._('Action') }}</th>
                        <th data-column-id="priority" data-type="numeric" data-visible="false">{{ lang._('Priority') }}</th>
                        <th data-column-id="vlanId" data-type="numeric" data-visible="false">{{ lang._('VLAN') }}</th>
                        <th data-column-id="minRisk" data-type="numeric" data-visible="false">{{ lang._('Minimum risk') }}</th>
                        <th data-column-id="description" data-type="string" data-formatter="karamazovSafeText" data-visible="false">{{ lang._('Description') }}</th>
                        <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false"></th>
                    </tr>
                </thead>
                <tbody></tbody>
                <tfoot>
                    <tr>
                        <td></td>
                        <td>
                            <button data-action="add" type="button" class="btn btn-xs btn-primary" title="{{ lang._('Add rule') }}">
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
        <div class="content-box-main karamazov-actions-row" style="margin-top: 0">
            <button class="btn btn-primary"
                    id="reconfigureAct"
                    data-endpoint="/api/karamazov/service/reconfigure"
                    data-label="{{ lang._('Validate and apply') }}"
                    data-error-title="{{ lang._('Error applying Karamazov DPI rules') }}"
                    type="button">
                <span class="fa fa-check"></span> {{ lang._('Validate and apply') }}
            </button>
        </div>
    </div>

    {{ partial("layout_partials/base_dialog", ['fields': formDialogDpiRule, 'id': 'DialogDpiRule', 'label': lang._('Edit application rule')]) }}
</div>

<script src="{{ cache_safe('/ui/js/karamazov/karamazov-ui.js') }}"></script>
