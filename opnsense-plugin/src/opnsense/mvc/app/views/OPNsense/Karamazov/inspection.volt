{#
 # Copyright (C) 2026 Karamazov NGFW Contributors
 # All rights reserved.
 #}

{{ partial("OPNsense/Karamazov/karamazov_styles") }}

<div class="karamazov-page" data-karamazov-page="inspection">
    <div id="karamazov-status-banner" class="alert alert-info hidden" role="status"></div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <h2>{{ lang._('Inspection and zones') }}</h2>
            <p class="text-muted">{{ lang._('A zone is a group of your interfaces (for example HOME, IOT, GUEST or SERVERS) with its own mode. Create as many as your network needs. Traffic is placed in a zone by the interface it arrives on, then by the networks configured on those interfaces; anything else is UNZONED and follows the "Traffic outside every zone" setting.') }}</p>
            <div class="alert alert-info __mt" role="note">
                <strong>{{ lang._('HTTPS:') }}</strong>
                {{ lang._('Encrypted traffic is judged by its metadata (server name, TLS fingerprint, certificate, timing) in every zone. Decrypting it through the web proxy is opt-in per zone and needs the devices there to trust the proxy certificate.') }}
            </div>
            <div id="zoneChangeMessage" class="alert alert-info __mt" style="display: none;" role="alert">
                {{ lang._('You have unapplied zone changes. Choose Save and apply to use them.') }}
            </div>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <h3>{{ lang._('Zones') }}</h3>
            <div class="table-responsive">
            <table id="grid-zones"
                   class="table table-condensed table-hover table-striped table-responsive"
                   data-editDialog="DialogZone"
                   data-editAlert="zoneChangeMessage">
                <thead>
                    <tr>
                        <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                        <th data-column-id="enabled" data-width="5em" data-type="string" data-formatter="rowtoggle">{{ lang._('On') }}</th>
                        <th data-column-id="name" data-type="string" data-formatter="karamazovSafeText">{{ lang._('Name') }}</th>
                        <th data-column-id="interfaces" data-type="string" data-formatter="karamazovSafeText">{{ lang._('Interfaces') }}</th>
                        <th data-column-id="mode" data-width="8em" data-type="string" data-formatter="karamazovSafeText">{{ lang._('Mode') }}</th>
                        <th data-column-id="icap" data-width="8em" data-type="string" data-formatter="boolean">{{ lang._('Proxy scan') }}</th>
                        <th data-column-id="description" data-type="string" data-formatter="karamazovSafeText">{{ lang._('Description') }}</th>
                        <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false"></th>
                    </tr>
                </thead>
                <tbody></tbody>
                <tfoot>
                    <tr>
                        <td></td>
                        <td>
                            <button data-action="add" type="button" class="btn btn-xs btn-primary" title="{{ lang._('Add zone') }}">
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
            <p class="karamazov-hint __mt">{{ lang._('No zones yet? Everything is UNZONED and only monitored. A typical home setup has one zone per network: LAN as HOME, an IoT VLAN as IOT in Enforce, a guest VLAN as GUEST.') }}</p>
        </div>
    </div>

    <div class="content-box __mb">
        {{ partial("layout_partials/base_form", ['fields': inspectionForm, 'id': 'frm_inspection']) }}
        <div class="content-box-main karamazov-actions-row">
            <button class="btn btn-primary" id="btn-apply-inspection" type="button">
                <span class="fa fa-check"></span> {{ lang._('Save and apply') }}
            </button>
            <button class="btn btn-default" id="btn-save-inspection" type="button">
                <span class="fa fa-save"></span> {{ lang._('Save only') }}
            </button>
            <span class="text-muted small">{{ lang._('Save and apply stores the settings, checks them and puts them into use. Save only stores them for later.') }}</span>
        </div>
    </div>

    {{ partial("layout_partials/base_dialog", ['fields': formDialogZone, 'id': 'DialogZone', 'label': lang._('Edit zone')]) }}
</div>

<script src="{{ cache_safe('/ui/js/karamazov/karamazov-ui.js') }}"></script>
