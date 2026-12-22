'use strict';
'require view';
'require rpc';
'require ui';
'require poll';
'require dom';

var callStatus = rpc.declare({ object: 'luci.karamazov', method: 'status', expect: { '': {} } });
var callFalseAlarm = rpc.declare({ object: 'luci.karamazov', method: 'false_alarm', params: [ 'id', 'value' ], expect: { '': {} } });
var callThreats = rpc.declare({ object: 'luci.karamazov', method: 'threats', params: [ 'limit', 'search' ], expect: { '': {} } });
var callBans = rpc.declare({ object: 'luci.karamazov', method: 'bans', expect: { '': {} } });
var callUnban = rpc.declare({ object: 'luci.karamazov', method: 'unban', params: [ 'target' ], expect: { '': {} } });
var callUpdateFeeds = rpc.declare({ object: 'luci.karamazov', method: 'update_feeds', expect: { '': {} } });

var SERVICE_NAMES = {
	enforcer: _('Blocking'),
	heuristics: _('Behaviour engine'),
	collect: _('Connection and DNS collector'),
	dpid: _('Deep packet inspection')
};

function fmtTime(ts) {
	if (!ts)
		return '-';
	var d = new Date(ts * 1000);
	return d.toLocaleString();
}

function actionLabel(action) {
	if (!action)
		return '-';
	if (action.indexOf('monitor_would_ban') === 0)
		return _('Would block (monitor)');
	if (action.indexOf('ban') >= 0)
		return _('Blocked');
	if (action.indexOf('alert') >= 0)
		return _('Alert');
	return action;
}

function statCard(label, value, id) {
	return E('div', { 'class': 'ifacebox', 'style': 'margin:.25em;min-width:11em;flex:1' }, [
		E('div', { 'class': 'ifacebox-head', 'style': 'font-weight:normal' }, label),
		E('div', { 'class': 'ifacebox-body' }, E('strong', { 'id': id, 'style': 'font-size:1.4em' }, [ String(value) ]))
	]);
}

function renderStatus(st) {
	var s = st.summary || {};
	var learn = st.self_learning || {};
	var learnText = _('Off');
	if (learn.enabled) {
		var last = (learn.last_result || {}).status;
		if (last === 'promoted' || last === 'not_due')
			learnText = _('Learned model in use');
		else if (last === 'rejected')
			learnText = _('Last attempt rejected; the factory model is still in use');
		else
			learnText = _('Collecting normal traffic: %d samples over %s hours').format(learn.samples || 0, String(learn.span_hours || 0));
	}
	var ad = st.adaptive || {};
	var adText = _('Off');
	if (ad.enabled) {
		if (ad.phase === 'watching')
			adText = _('Watching %d devices').format(ad.devices || 0);
		else if (ad.phase === 'unreadable')
			adText = _('Saved state cannot be read');
		else
			adText = _('Learning; alerts start after about 24 hours');
		if (ad.ignored_hosts)
			adText += ' ' + _('(more devices than the limit: raise "Most devices to learn" in the settings)');
		if (ad.errors)
			adText += ' ' + _('(%d events could not be used, see the system log)').format(ad.errors);
	}
	var modeText = !st.enabled ? _('Off') : (st.mode === 'enforce' ? _('Enforce') : _('Monitor'));

	var services = E('ul', { 'style': 'margin:0' });
	Object.keys(SERVICE_NAMES).forEach(function(k) {
		var running = st.services && st.services[k];
		if (k === 'dpid' && !running)
			return;
		services.appendChild(E('li', {}, [
			E('span', { 'style': 'color:' + (running ? '#2a7d2a' : '#b00020') }, running ? '\u25cf ' : '\u25cb '),
			SERVICE_NAMES[k] + ': ' + (running ? _('running') : _('stopped'))
		]));
	});

	return E('div', {}, [
		E('div', { 'style': 'display:flex;flex-wrap:wrap' }, [
			statCard(_('Mode'), modeText, 'k-mode'),
			statCard(_('Findings'), s.total_findings || 0, 'k-findings'),
			statCard(_('High severity'), s.high_severity || 0, 'k-high'),
			statCard(_('Blocks'), s.blocked_actions || 0, 'k-blocks'),
			statCard(_('Would have blocked'), s.would_block || 0, 'k-would'),
			statCard(_('Active bans'), st.active_bans == null ? '-' : st.active_bans, 'k-bans')
		]),
		E('div', { 'class': 'cbi-section' }, [
			E('p', {}, [ E('strong', {}, _('Services')) ]),
			services,
			E('p', {}, [ E('strong', {}, _('Firewall table')), ' ',
				st.firewall_table_loaded ? _('loaded (runs before firewall4)') : _('not loaded') ]),
			E('p', {}, [ E('strong', {}, _('Device behaviour')), ' ', adText ]),
			E('p', {}, [ E('strong', {}, _('Self-learning')), ' ', learnText ]),
			E('p', {}, [ E('strong', {}, _('Feeds')), ' ',
				String((s.feeds && s.feeds.active_feed_count) || 0) + ' ' + _('active') ])
		])
	]);
}

function threatsTable(data, onMark) {
	var rows = (data && data.items) || [];
	var table = E('table', { 'class': 'table', 'id': 'k-threats' }, [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, _('Time')),
			E('th', { 'class': 'th' }, _('Score')),
			E('th', { 'class': 'th' }, _('Check')),
			E('th', { 'class': 'th' }, _('Source')),
			E('th', { 'class': 'th' }, _('Destination')),
			E('th', { 'class': 'th' }, _('What happened')),
			E('th', { 'class': 'th' }, _('Action'))
		])
	]);
	if (!rows.length) {
		table.appendChild(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td', 'colspan': 7 }, E('em', {}, _('Nothing found yet.')))
		]));
		return table;
	}
	rows.forEach(function(r) {
		var dst = r.dst_ip + (r.dst_port ? ':' + r.dst_port : '');
		if (r.sni)
			dst += ' (' + r.sni + ')';
		table.appendChild(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ fmtTime(r.ts) ]),
			E('td', { 'class': 'td' }, [ String(r.score) ]),
			E('td', { 'class': 'td' }, [ r.detector ]),
			E('td', { 'class': 'td' }, [ r.src_ip ]),
			E('td', { 'class': 'td' }, [ dst ]),
			E('td', { 'class': 'td' }, [
				r.summary,
				r.repeats > 1 ? E('div', {}, E('small', {}, [ _('Seen %d times, last %s').format(r.repeats, fmtTime(r.last_ts)) ])) : '',
				r.incident ? E('div', {}, E('small', {}, [ _('Incident') + ' ' + r.incident ])) : ''
			]),
			E('td', { 'class': 'td' }, [
				actionLabel(r.action),
				r.block_held ? E('div', {}, E('small', {}, [ _('Not blocked') + ': ' + r.block_held ])) : '',
				E('div', {}, E('button', {
					'class': 'btn cbi-button',
					'aria-pressed': r.false_alarm ? 'true' : 'false',
					'title': _('The same check stays quiet for this device and destination until you take the mark back.'),
					'click': ui.createHandlerFn(this, function() { return onMark(r.id, !r.false_alarm); })
				}, r.false_alarm ? _('Not a false alarm') : _('False alarm')))
			])
		]));
	});
	return table;
}

function bansTable(data, onUnban) {
	var bans = (data && data.bans) || [];
	var table = E('table', { 'class': 'table', 'id': 'k-bans-table' }, [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, _('Address')),
			E('th', { 'class': 'th' }, _('Reason')),
			E('th', { 'class': 'th' }, _('Until')),
			E('th', { 'class': 'th cbi-section-actions' }, '')
		])
	]);
	if (data && data.ok === false) {
		table.appendChild(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td', 'colspan': 4 }, E('em', {}, _('The blocking service is not running.')))
		]));
		return table;
	}
	if (!bans.length) {
		table.appendChild(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td', 'colspan': 4 }, E('em', {}, _('No addresses are blocked right now.')))
		]));
		return table;
	}
	bans.forEach(function(b) {
		table.appendChild(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ b.target ]),
			E('td', { 'class': 'td' }, [ b.reason ]),
			E('td', { 'class': 'td' }, [ fmtTime(b.expires_at) ]),
			E('td', { 'class': 'td cbi-section-actions' }, E('button', {
				'class': 'btn cbi-button cbi-button-negative',
				'aria-label': _('Unblock') + ' ' + b.target,
				'click': ui.createHandlerFn(this, function() { return onUnban(b.target); })
			}, _('Unblock')))
		]));
	});
	return table;
}

return view.extend({
	load: function() {
		return Promise.all([
			L.resolveDefault(callStatus(), {}),
			L.resolveDefault(callThreats(50, ''), {}),
			L.resolveDefault(callBans(), {})
		]);
	},

	refresh: function() {
		var self = this;
		return Promise.all([
			L.resolveDefault(callStatus(), {}),
			L.resolveDefault(callThreats(50, ''), {}),
			L.resolveDefault(callBans(), {})
		]).then(function(res) {
			dom.content(document.getElementById('k-status'), renderStatus(res[0]));
			dom.content(document.getElementById('k-threats-wrap'), threatsTable(res[1], self.mark.bind(self)));
			dom.content(document.getElementById('k-bans-wrap'), bansTable(res[2], self.unban.bind(self)));
		});
	},

	mark: function(id, value) {
		var self = this;
		return callFalseAlarm(id, value ? 1 : 0).then(function(res) {
			if (!res || !res.ok)
				ui.addNotification(null, E('p', {}, _('Could not update the finding.')), 'warning');
			return self.refresh();
		});
	},

	unban: function(target) {
		var self = this;
		return callUnban(target).then(function(res) {
			if (res && res.ok)
				ui.addNotification(null, E('p', {}, _('Unblocked %s.').format(target)), 'info');
			else
				ui.addNotification(null, E('p', {}, _('Could not unblock %s.').format(target)), 'warning');
			return self.refresh();
		});
	},

	updateFeeds: function() {
		return callUpdateFeeds().then(function(res) {
			if (res && res.status === 'already_running')
				ui.addNotification(null, E('p', {}, _('A feed update is already running.')), 'info');
			else if (res && res.ok)
				ui.addNotification(null, E('p', {}, _('Feed update started. It can take a few minutes.')), 'info');
			else
				ui.addNotification(null, E('p', {}, _('Could not start the feed update.')), 'warning');
		});
	},

	render: function(res) {
		var self = this;
		var view = E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Karamazov')),
			E('div', { 'class': 'cbi-map-descr' }, _('Watches connections and DNS questions for behaviour that looks like malware, scanning or data theft, and records it as incidents. In Enforce mode it also blocks outside addresses when two kinds of evidence agree.')),
			E('div', { 'id': 'k-status', 'role': 'status', 'aria-live': 'polite' }, renderStatus(res[0])),
			E('div', { 'style': 'margin:.5em 0' }, [
				E('button', {
					'class': 'btn cbi-button cbi-button-action',
					'click': ui.createHandlerFn(this, 'updateFeeds')
				}, _('Update feeds now'))
			]),
			E('h3', {}, _('Recent findings')),
			E('div', { 'id': 'k-threats-wrap' }, threatsTable(res[1], this.mark.bind(this))),
			E('h3', {}, _('Blocked addresses')),
			E('div', { 'id': 'k-bans-wrap' }, bansTable(res[2], this.unban.bind(this)))
		]);
		poll.add(function() { return self.refresh(); }, 10);
		return view;
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
