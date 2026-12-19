{#
 # Copyright (C) 2026 Karamazov NGFW Contributors
 # All rights reserved.
 #}

{{ partial("OPNsense/Karamazov/karamazov_styles") }}

<div class="karamazov-page" data-karamazov-page="heuristics">
    <div id="karamazov-status-banner" class="alert alert-info hidden" role="status"></div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <h2>{{ lang._('Behaviour checks') }}</h2>
            <p class="text-muted">{{ lang._('Ten detectors look for suspicious behaviour instead of known signatures, for example malware calling home at regular intervals, data leaving in bulk, or made-up domain names. Each finding gets a score from 0 to 100, and the score decides what happens.') }}</p>
            <div class="karamazov-stats __mt">
                <div class="karamazov-stat">
                    <div class="karamazov-stat-label">{{ lang._('Score 40 to 69') }}</div>
                    <div class="karamazov-stat-value karamazov-stat-text">{{ lang._('Alert only') }}</div>
                </div>
                <div class="karamazov-stat">
                    <div class="karamazov-stat-label">{{ lang._('Score 70 to 89') }}</div>
                    <div class="karamazov-stat-value karamazov-stat-text">{{ lang._('Block 15 minutes') }}</div>
                </div>
                <div class="karamazov-stat">
                    <div class="karamazov-stat-label">{{ lang._('Score 90 to 100') }}</div>
                    <div class="karamazov-stat-value karamazov-stat-text">{{ lang._('Block 24 hours') }}</div>
                </div>
            </div>
            <p class="karamazov-hint __mt">{{ lang._('These are the default thresholds; change them under Response thresholds below. Blocking only happens in zones set to enforce, and never for internal hosts unless you opt in.') }}</p>
        </div>
    </div>

    <div class="content-box __mb">
        {{ partial("layout_partials/base_form", ['fields': heuristicsForm, 'id': 'frm_heuristics']) }}
        <div class="content-box-main karamazov-actions-row">
            <button class="btn btn-primary" id="btn-save-heuristics" type="button">
                <span class="fa fa-save"></span> {{ lang._('Save') }}
            </button>
            <button class="btn btn-default" id="btn-apply-heuristics" type="button">
                <span class="fa fa-check"></span> {{ lang._('Validate and apply') }}
            </button>
            <span class="text-muted small">{{ lang._('Higher sensitivity raises the score of each finding, so more findings reach the alert and block thresholds.') }}</span>
        </div>
    </div>
</div>

<script src="{{ cache_safe('/ui/js/karamazov/karamazov-ui.js') }}"></script>
