{#
 # Copyright (C) 2026 Karamazov NGFW Contributors
 # All rights reserved.
 #}

{{ partial("OPNsense/Karamazov/karamazov_styles") }}

<div class="karamazov-page" data-karamazov-page="antivirus">
    <div id="karamazov-status-banner" class="alert alert-info hidden" role="status"></div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <h2>{{ lang._('File scanning') }}</h2>
            <p class="text-muted">{{ lang._('Files that cross the firewall are checked in stages: file type and structure, YARA rules, ClamAV signatures, and optionally a VirusTotal lookup by hash (the file itself is never uploaded). Files that fail are moved to quarantine.') }}</p>
        </div>
    </div>

    <div class="content-box __mb">
        {{ partial("layout_partials/base_form", ['fields': antivirusForm, 'id': 'frm_antivirus']) }}
        <div class="content-box-main">
            <div class="karamazov-actions-row" style="margin-top: 0">
                <button class="btn btn-default" id="btn-validate-yara" type="button">
                    <span class="fa fa-shield"></span> {{ lang._('Check YARA rules') }}
                </button>
                <button class="btn btn-primary" id="btn-save-antivirus" type="button">
                    <span class="fa fa-save"></span> {{ lang._('Save') }}
                </button>
                <button class="btn btn-default" id="btn-apply-antivirus" type="button">
                    <span class="fa fa-check"></span> {{ lang._('Validate and apply') }}
                </button>
            </div>
            <div id="karamazov-yara-result" class="alert hidden __mt" role="status"></div>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="karamazov-head">
                <div>
                    <h3>{{ lang._('Quarantine') }}</h3>
                    <p class="text-muted">{{ lang._('Quarantined files are stored scrambled and cannot be run or downloaded from here. Once the size limit is reached, the oldest files are removed first.') }}</p>
                </div>
                <div class="karamazov-head-tools">
                    <button type="button" class="btn btn-default btn-sm" id="btn-quarantine-refresh">
                        <span class="fa fa-refresh"></span> {{ lang._('Refresh') }}
                    </button>
                    <button type="button" class="btn btn-default btn-sm" id="btn-quarantine-purge">
                        <span class="fa fa-trash text-danger"></span> {{ lang._('Empty quarantine') }}
                    </button>
                </div>
            </div>
            <div class="table-responsive">
                <table class="table table-condensed table-hover">
                    <thead>
                        <tr>
                            <th>{{ lang._('Time (UTC)') }}</th>
                            <th>{{ lang._('File name') }}</th>
                            <th>{{ lang._('Caught by') }}</th>
                            <th>{{ lang._('Score') }}</th>
                            <th>{{ lang._('Size (bytes)') }}</th>
                            <th>{{ lang._('Reason') }}</th>
                            <th>{{ lang._('SHA-256') }}</th>
                            <th></th>
                        </tr>
                    </thead>
                    <tbody id="karamazov-quarantine-tbody">
                        <tr class="karamazov-empty-row"><td colspan="8" class="text-muted">{{ lang._('Quarantine is empty.') }}</td></tr>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<script src="{{ cache_safe('/ui/js/karamazov/karamazov-ui.js') }}"></script>
