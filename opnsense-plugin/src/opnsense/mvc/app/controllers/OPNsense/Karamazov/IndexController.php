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
 * Page controller for Services -> Karamazov NGFW UI routes.
 */
class IndexController extends \OPNsense\Base\IndexController
{
    /**
     * Default entry route renders the Karamazov NGFW dashboard.
     */
    public function indexAction()
    {
        $this->dashboardAction();
    }

    /**
     * Dashboard overview and core service controls.
     */
    public function dashboardAction()
    {
        $this->view->title = gettext('Karamazov NGFW - Dashboard');
        $this->view->generalForm = $this->getForm('general');
        $this->view->pick('OPNsense/Karamazov/dashboard');
    }

    /**
     * Unified real-time threat monitor (SSE stream + query table).
     */
    public function threatsAction()
    {
        $this->view->title = gettext('Karamazov NGFW - Threats');
        $this->view->pick('OPNsense/Karamazov/threats');
    }

    /**
     * Packet inspection, user-defined zones, QUIC force-TCP, and ICAP settings.
     */
    public function inspectionAction()
    {
        $this->view->title = gettext('Karamazov NGFW - Inspection');
        $this->view->inspectionForm = $this->getForm('inspection');
        $this->view->formDialogZone = $this->getForm('zone');
        $this->view->pick('OPNsense/Karamazov/inspection');
    }

    /**
     * Active Layer-7 DPI rule editor (libndpi policy).
     */
    public function dpiAction()
    {
        $this->view->title = gettext('Karamazov NGFW - Active DPI');
        $this->view->dpiRuleForm = $this->getForm('dpiRule');
        $this->view->formDialogDpiRule = $this->view->dpiRuleForm;
        $this->view->pick('OPNsense/Karamazov/dpi');
    }

    /**
     * 10-detector behavioral zero-day heuristic configuration.
     */
    public function heuristicsAction()
    {
        $this->view->title = gettext('Karamazov NGFW - Heuristics');
        $this->view->heuristicsForm = $this->getForm('heuristics');
        $this->view->pick('OPNsense/Karamazov/heuristics');
    }

    /**
     * 5-stage Active AV, quarantine vault, and custom YARA rule editor.
     */
    public function antivirusAction()
    {
        $this->view->title = gettext('Karamazov NGFW - Active AV');
        $this->view->antivirusForm = $this->getForm('antivirus');
        $this->view->pick('OPNsense/Karamazov/antivirus');
    }

    /**
     * The admin's own block lists, IDS rules, feeds, and the rules file import/export.
     */
    public function rulesAction()
    {
        $this->view->title = gettext('Karamazov NGFW - Rules & Lists');
        $this->view->rulesForm = $this->getForm('rules');
        $this->view->formDialogCustomFeed = $this->getForm('customFeed');
        $this->view->pick('OPNsense/Karamazov/rules');
    }

    /**
     * Threat intelligence feeds, ML model rollback, bans, and self-test.
     */
    public function policyAction()
    {
        $this->view->title = gettext('Karamazov NGFW - Policy & Rollback');
        $this->view->generalForm = $this->getForm('general');
        $this->view->pick('OPNsense/Karamazov/policy');
    }
}
