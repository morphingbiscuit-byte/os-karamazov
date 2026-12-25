{#
 # Copyright (C) 2026 Karamazov NGFW Contributors
 # All rights reserved.
 #
 # Shared layout for every Karamazov page. Scoped to .karamazov-page so OPNsense core pages are untouched.
 # One spacing scale (4/8/12/16/20 px). Containers query their own width, so layouts adapt to the
 # narrow content column next to the OPNsense menu, not just to the window size.
 #}
<style>
    /* Results stay in view below the fixed bar of OPNsense: the buttons of a long form are far from the top. */
    .karamazov-page #karamazov-status-banner { position: sticky; top: 60px; z-index: 20; }
    .karamazov-page .content-box { container-type: inline-size; }
    .karamazov-page .content-box-main { padding: 16px 20px 20px; }
    .karamazov-page h2, .karamazov-page h3, .karamazov-page h4 { margin: 0; text-wrap: balance; overflow-wrap: anywhere; }
    .karamazov-page h2 { font-size: 20px; }
    .karamazov-page h3 { font-size: 16px; font-weight: 600; }
    .karamazov-page h4 { font-size: 14px; font-weight: 600; }
    .karamazov-page p { text-wrap: pretty; overflow-wrap: anywhere; }
    .karamazov-page p.text-muted { margin: 4px 0 0; max-width: 75ch; }
    .karamazov-page code { white-space: normal; overflow-wrap: anywhere; }

    /* Section header: title and description on the left, tools on the right, wraps instead of overlapping. */
    .karamazov-page .karamazov-head { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 8px 16px; margin-bottom: 16px; }
    .karamazov-page .karamazov-head > :first-child { flex: 1 1 280px; min-width: 0; }
    .karamazov-page .karamazov-head-tools { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; flex: 0 0 auto; max-width: 100%; }

    /* Field grids: label above control, columns fill the space and drop to one column when narrow. */
    .karamazov-page .karamazov-fields { display: grid; grid-template-columns: repeat(auto-fill, minmax(170px, 1fr)); gap: 12px 16px; align-items: end; }
    .karamazov-page .karamazov-field { display: flex; flex-direction: column; gap: 4px; min-width: 0; margin: 0; }
    .karamazov-page .karamazov-field > label { margin: 0; font-weight: 600; font-size: 12px; }
    .karamazov-page .karamazov-field .help-block, .karamazov-page .karamazov-hint { margin: 0; font-size: 12px; opacity: .75; }
    .karamazov-page .karamazov-actions-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-top: 16px; }
    .karamazov-page .karamazov-actions-row .text-muted { margin-left: 4px; }

    /* Native selects: the theme's small size draws the arrow over the text, so size them by content. */
    .karamazov-page select.form-control { height: auto; min-height: 34px; padding: 6px 28px 6px 10px; line-height: 1.4; text-overflow: ellipsis; }
    .karamazov-page .form-control { min-width: 0; max-width: 100%; }
    .karamazov-page textarea.form-control, .karamazov-page form textarea { width: 100%; font-family: Menlo, Consolas, monospace; font-size: 12px; }
    .karamazov-page form .table > tbody > tr > td { vertical-align: top; }
    .karamazov-page .karamazov-list-tools select.form-control, .karamazov-page .karamazov-inline-select { width: 220px; flex: 0 1 auto; }
    .karamazov-page .karamazov-check-list { margin: 4px 0 0; padding-left: 18px; font-size: 12px; overflow-wrap: anywhere; }

    /* Setup check list: status label, then title, detail and fix; wraps on narrow screens. */
    .karamazov-page .karamazov-health { list-style: none; margin: 0; padding: 0; }
    .karamazov-page .karamazov-health > li { display: flex; gap: 10px; align-items: flex-start; padding: 8px 0; border-top: 1px solid rgba(128, 128, 128, 0.25); }
    .karamazov-page .karamazov-health > li:first-child { border-top: 0; }
    .karamazov-page .karamazov-health .label { flex: 0 0 64px; box-sizing: border-box; text-align: center; margin-top: 2px; }
    .karamazov-page .karamazov-health-body { flex: 1 1 auto; min-width: 0; overflow-wrap: anywhere; }
    .karamazov-page .karamazov-health-fix { display: block; font-size: 12px; opacity: .75; margin-top: 2px; }

    /* Stat tiles. */
    .karamazov-page .karamazov-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; }
    .karamazov-page .karamazov-stat { padding: 12px 14px; border-radius: 4px;
        box-shadow: 0 0 0 1px rgba(128, 128, 128, 0.3), 0 1px 2px rgba(0, 0, 0, 0.04); min-width: 0; }
    .karamazov-page .karamazov-stat-label { font-size: 12px; opacity: .75; line-height: 1.3; }
    .karamazov-page .karamazov-stat-value { margin-top: 4px; font-size: 26px; font-weight: 600; line-height: 1.1; font-variant-numeric: tabular-nums; }

    .karamazov-page .karamazov-stat-value.karamazov-stat-text { font-size: 16px; }

    /* Cards (rollback levels etc.). */
    .karamazov-page .karamazov-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
    .karamazov-page .karamazov-card { display: flex; flex-direction: column; gap: 8px; padding: 14px; border-radius: 4px; min-width: 0;
        box-shadow: 0 0 0 1px rgba(128, 128, 128, 0.3), 0 1px 2px rgba(0, 0, 0, 0.04); }
    .karamazov-page .karamazov-card p { margin: 0; }
    .karamazov-page .karamazov-card .karamazov-card-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: auto; }

    /* Tables: always scroll inside their box (Bootstrap only does this below 768 px), headers never wrap. */
    .karamazov-page .table-responsive { overflow-x: auto; border: 0; margin-bottom: 0; }
    .karamazov-page .table { margin-bottom: 0; }
    .karamazov-page .table > thead > tr > th { font-size: 12px; font-weight: 600; opacity: .75; border-bottom-width: 1px; white-space: nowrap; }
    .karamazov-page .table > tbody > tr > td { vertical-align: middle; padding-top: 8px; padding-bottom: 8px; }
    .karamazov-page td.karamazov-num, .karamazov-page .karamazov-num { font-variant-numeric: tabular-nums; }
    .karamazov-page td.karamazov-summary { min-width: 200px; max-width: 360px; overflow-wrap: anywhere; }
    .karamazov-page td.karamazov-mono { font-family: Menlo, Consolas, monospace; font-size: 12px; white-space: nowrap; }
    .karamazov-page td.karamazov-actions { white-space: nowrap; text-align: right; height: 41px; }
    .karamazov-page td.karamazov-actions .btn + .btn { margin-left: 4px; }
    .karamazov-page td.karamazov-actions .btn.karamazov-stop { color: #a94442; }
    /* Findings the admin marked as false alarms: muted text, struck summary. */
    .karamazov-page tr.karamazov-false-alarm-row td { opacity: .75; }
    .karamazov-page tr.karamazov-false-alarm-row td.karamazov-summary { text-decoration: line-through; }

    /* OPNsense settings forms (base_form): wider labels, help text shown under each field. */
    .karamazov-page form table colgroup col:nth-child(1) { width: 34% !important; }
    .karamazov-page form table colgroup col:nth-child(2) { width: 46% !important; }
    .karamazov-page form table colgroup col:nth-child(3) { width: 20% !important; }
    .karamazov-page form table td { vertical-align: top; overflow-wrap: anywhere; }
    .karamazov-page form table .control-label b { font-weight: 600; }
    .karamazov-page form table [data-for^="help_for_"] small { display: block; margin-top: 4px; opacity: .75; line-height: 1.45; }
    .karamazov-page .karamazov-settings-head { padding: 16px 20px 8px; }
    .karamazov-page form table thead h2, .karamazov-page form table thead th { font-size: 14px; font-weight: 600; margin: 0; padding-top: 14px; color: inherit; }

    /* Narrow column: stack label above control so nothing is squeezed into 3 or 4 lines. */
    @container (max-width: 640px) {
        .karamazov-page form table colgroup { display: none; }
        .karamazov-page form table, .karamazov-page form table tbody, .karamazov-page form table tr { display: block; width: 100% !important; }
        .karamazov-page form table td { display: block; width: 100% !important; border: 0 !important; padding: 2px 10px; }
        .karamazov-page form table tr { padding: 6px 0; border-top: 1px solid rgba(128, 128, 128, 0.25); }
        .karamazov-page form table td .form-control, .karamazov-page form table td .bootstrap-select { max-width: 360px; }
        .karamazov-page form table td:nth-child(3) { padding: 0 10px; }
        .karamazov-page form table td:nth-child(3):not(:has(.help-block:not(:empty))) { display: none; }
        .karamazov-page .content-box-main { padding: 14px 14px 16px; }
    }
</style>
