'use strict';
'require view';
'require rpc';
'require ui';
'require poll';
'require dom';

var callStatus = rpc.declare({ object: 'luci.karamazov', method: 'status', expect: { '': {} } });
var callFalseAlarm = rpc.declare({ object: 'luci.karamazov', method: 'false_alarm', params: [ 'id', 'value' ], expect: { '': {} } });
var callConfirm = rpc.declare({ object: 'luci.karamazov', method: 'confirm_attack', params: [ 'id', 'value' ], expect: { '': {} } });
var callThreats = rpc.declare({ object: 'luci.karamazov', method: 'threats', params: [ 'limit', 'search' ], expect: { '': {} } });
var callBans = rpc.declare({ object: 'luci.karamazov', method: 'bans', expect: { '': {} } });
var callUnban = rpc.declare({ object: 'luci.karamazov', method: 'unban', params: [ 'target' ], expect: { '': {} } });
var callSilenced = rpc.declare({ object: 'luci.karamazov', method: 'silenced', expect: { '': {} } });
var callUnsilence = rpc.declare({ object: 'luci.karamazov', method: 'unsilence', params: [ 'id' ], expect: { '': {} } });
var callUpdateFeeds = rpc.declare({ object: 'luci.karamazov', method: 'update_feeds', expect: { '': {} } });

var SERVICE_NAMES = {
	enforcer: _('Blocking'),
	heuristics: _('Behaviour engine'),
	collect: _('Connection and DNS collector'),
	dpid: _('Deep packet inspection'),
	ips: _('Intrusion prevention')
};

var CAPTURE_STATES = {
	watching: _('watching'),
	missing: _('not there or down'),
	unreadable: _('a kind it cannot read'),
	starting: _('starting'),
	stopped: _('stopped')
};

var ZONE_MODES = { disabled: _('Off'), monitor: _('Monitor'), enforce: _('Enforce') };

function captureList(items) {
	return E('ul', { 'style': 'margin:0', 'id': 'k-interfaces' }, items.map(function(i) {
		var text = i.name + ': ' + (CAPTURE_STATES[i.state] || i.state);
		if (i.state === 'watching')
			text += ', ' + _('%d packets').format(i.packets);
		if (i.dropped)
			text += ', ' + _('%d missed because the router was too busy').format(i.dropped);
		return E('li', {}, [
			E('span', { 'style': 'color:' + (i.state === 'watching' ? '#2a7d2a' : '#b00020') }, i.state === 'watching' ? '\u25cf ' : '\u25cb '),
			text
		]);
	}));
}

function zoneList(zones) {
	return E('ul', { 'style': 'margin:0', 'id': 'k-zones' }, zones.map(function(z) {
		var where = (z.networks || []).join(', ');
		return E('li', {}, [ z.name + ': ' + (ZONE_MODES[z.mode] || z.mode) + ', ' +
			(where || _('no network of yours found, so this zone covers nothing')) ]);
	}));
}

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
	var ips = st.ips || {};
	var ipsText = _('Off');
	if (ips.mode === 'detect' || ips.mode === 'prevent') {
		ipsText = (ips.mode === 'prevent' ? _('Prevent') : _('Detect')) + ': ' +
			_('%d rules, %d packets read, %d matches, %d connections cut off').format(ips.rules || 0, ips.packets || 0, ips.alerts || 0, ips.blocked || 0);
		if (ips.skipped)
			ipsText += '. ' + _('%d packets were not read completely, because the traffic asked for too much work').format(ips.skipped);
		if (ips.chains_loaded === false)
			ipsText += '. ' + _('The firewall does not hand over packets; see the system log');
		else if (ips.offload_hides_traffic)
			ipsText += '. ' + _('Flow offloading hides traffic from it at the moment');
	}
	var modeText = !st.enabled ? _('Off') : (st.mode === 'enforce' ? _('Enforce') : _('Monitor'));

	var services = E('ul', { 'style': 'margin:0' });
	Object.keys(SERVICE_NAMES).forEach(function(k) {
		var running = st.services && st.services[k];
		if ((k === 'dpid' || (k === 'ips' && (st.ips || {}).mode === 'off')) && !running)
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
			(st.dpi_interfaces || []).length ? E('p', {}, [ E('strong', {}, _('Packet inspection on')) ]) : '',
			(st.dpi_interfaces || []).length ? captureList(st.dpi_interfaces) : '',
			(st.zones || []).length ? E('p', {}, [ E('strong', {}, _('Zones')) ]) : '',
			(st.zones || []).length ? zoneList(st.zones) : '',
			E('p', {}, [ E('strong', {}, _('Firewall table')), ' ',
				st.firewall_table_loaded ? _('loaded (runs before firewall4)') : _('not loaded') ]),
			E('p', {}, [ E('strong', {}, _('Intrusion prevention')), ' ', ipsText ]),
			E('p', {}, [ E('strong', {}, _('Device behaviour')), ' ', adText ]),
			E('p', {}, [ E('strong', {}, _('Self-learning')), ' ', learnText ]),
			E('p', {}, [ E('strong', {}, _('Feeds')), ' ',
				String((s.feeds && s.feeds.active_feed_count) || 0) + ' ' + _('active') ])
		])
	]);
}

function threatsTable(data, onMark, onConfirm) {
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
				r.shown_again ? E('div', {}, E('small', {}, [ (r.shown_again === 'ended'
					? _('Marked as a false alarm on %s; that mark has ended and this still happens')
					: _('Marked as a false alarm on %s; it is now much larger')).format(fmtTime(r.marked_before)) ])) : '',
				r.hint ? E('div', {}, E('small', {}, [ _('Only a hint: unusual for this device, without any other sign so far. Not counted above') ])) : '',
				r.incident ? E('div', {}, E('small', {}, [ _('Incident') + ' ' + r.incident ])) : ''
			]),
			E('td', { 'class': 'td' }, [
				actionLabel(r.action),
				r.block_held ? E('div', {}, E('small', {}, [ _('Not blocked') + ': ' + r.block_held ])) : '',
				E('div', {}, E('button', {
					'class': 'btn cbi-button',
					'aria-pressed': r.false_alarm ? 'true' : 'false',
					'title': _('The same check stays quiet for this device and destination for a week, unless it grows to more than twice its size. Mark it again after that and it stays quiet for a month.'),
					'click': ui.createHandlerFn(this, function() { return onMark(r.id, !r.false_alarm); })
				}, r.false_alarm ? _('Not a false alarm') : _('False alarm'))),
				E('div', {}, E('button', {
					'class': 'btn cbi-button',
					'aria-pressed': r.confirmed ? 'true' : 'false',
					'title': _('Similar behaviour is then reported earlier. This does not block anything.'),
					'click': ui.createHandlerFn(this, function() { return onConfirm(r.id, !r.confirmed); })
				}, r.confirmed ? _('Not confirmed') : _('Real attack')))
			])
		]));
	});
	return table;
}

function silencedWhat(s) {
	var what = String(s.behaviour || s.detector).replace(/_/g, ' ');
	var port = s.port ? ' ' + _('port %d').format(s.port) : '';
	if (s.kind === 'destination')
		return _('%s to %s, from any device').format(what, s.destination + port);
	if (s.kind === 'zone')
		return _('%s in zone %s, device model only').format(what + port, s.zone || '-');
	return s.destination ? _('%s of %s to %s').format(what, s.device, s.destination + port) : _('%s of %s').format(what + port, s.device);
}

function silencedLimit(s) {
	if (!(s.largest > 0))
		return '-';
	if (s.size_of === 'bytes_out')
		return (s.largest / 1e6).toFixed(1) + ' MB';
	if (s.size_of === 'level')
		return _('strength %s').format(String(Math.round(s.largest * 10) / 10));
	return String(Math.round(s.largest * 10) / 10) + ' ' + String(s.size_of || '').replace(/_/g, ' ');
}

function silencedTable(data, onUndo) {
	var items = (data && data.items) || [];
	var table = E('table', { 'class': 'table', 'id': 'k-silenced' }, [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, _('What is quiet')),
			E('th', { 'class': 'th' }, _('Until')),
			E('th', { 'class': 'th' }, _('Largest size covered')),
			E('th', { 'class': 'th' }, _('Times hidden on other devices')),
			E('th', { 'class': 'th cbi-section-actions' }, '')
		])
	]);
	if (!items.length) {
		table.appendChild(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td', 'colspan': 5 }, E('em', {},
				data && data.ok === false ? _('The list could not be read.') : _('Nothing is silenced.')))
		]));
		return table;
	}
	items.forEach(function(s) {
		table.appendChild(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [
				silencedWhat(s),
				E('div', {}, E('small', {}, [ s.kind === 'mark' ? s.summary : _('Learned from marks on %d devices').format(s.devices) ]))
			]),
			E('td', { 'class': 'td' }, [ fmtTime(s.until) ]),
			E('td', { 'class': 'td' }, [ silencedLimit(s) ]),
			E('td', { 'class': 'td' }, [ s.kind === 'mark' ? '-' : String(s.hidden || 0) ]),
			E('td', { 'class': 'td cbi-section-actions' }, E('button', {
				'class': 'btn cbi-button',
				'aria-label': _('Undo') + ': ' + silencedWhat(s),
				'click': ui.createHandlerFn(this, function() { return onUndo(s.id); })
			}, _('Undo')))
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

/* Each answer starts a program on the router, so the poll asks for the list that rarely changes once a minute. */
function ask(silenced) {
	return Promise.all([
		L.resolveDefault(callStatus(), {}),
		L.resolveDefault(callThreats(50, ''), {}),
		L.resolveDefault(callBans(), {}),
		silenced ? L.resolveDefault(callSilenced(), {}) : null
	]);
}

return view.extend({
	load: function() {
		return ask(true);
	},

	refresh: function(silenced) {
		var self = this;
		return ask(silenced).then(function(res) {
			dom.content(document.getElementById('k-status'), renderStatus(res[0]));
			dom.content(document.getElementById('k-threats-wrap'), threatsTable(res[1], self.mark.bind(self), self.confirm.bind(self)));
			dom.content(document.getElementById('k-bans-wrap'), bansTable(res[2], self.unban.bind(self)));
			if (res[3])
				dom.content(document.getElementById('k-silenced-wrap'), silencedTable(res[3], self.unsilence.bind(self)));
		});
	},

	mark: function(id, value) { return this.set(callFalseAlarm, id, value); },
	confirm: function(id, value) { return this.set(callConfirm, id, value); },

	set: function(call, id, value) {
		var self = this;
		return call(id, value ? 1 : 0).then(function(res) {
			if (!res || !res.ok)
				ui.addNotification(null, E('p', {}, _('Could not update the finding.')), 'warning');
			else if (res.silence)
				ui.addNotification(null, E('p', {}, [ _('Quiet until %s: %s. Undo it under Silenced.').format(fmtTime(res.silence.until), silencedWhat(res.silence)) ]
					.concat((res.learned || []).map(function(s) {
						return ' ' + _('Learned from %d devices: %s is quiet too.').format(s.devices, silencedWhat(s));
					}))), 'info');
			return self.refresh(true);
		});
	},

	unsilence: function(id) {
		var self = this;
		return callUnsilence(id).then(function(res) {
			if (!res || !res.ok)
				ui.addNotification(null, E('p', {}, _('Could not undo it.')), 'warning');
			return self.refresh(true);
		});
	},

	unban: function(target) {
		var self = this;
		return callUnban(target).then(function(res) {
			if (res && res.ok)
				ui.addNotification(null, E('p', {}, _('Unblocked %s.').format(target)), 'info');
			else
				ui.addNotification(null, E('p', {}, _('Could not unblock %s.').format(target)), 'warning');
			return self.refresh(true);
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
			E('div', { 'id': 'k-threats-wrap' }, threatsTable(res[1], this.mark.bind(this), this.confirm.bind(this))),
			E('h3', {}, _('Silenced')),
			E('p', {}, _('What your false alarm marks keep quiet, until when, and up to which size.')),
			E('div', { 'id': 'k-silenced-wrap' }, silencedTable(res[3], this.unsilence.bind(this))),
			E('h3', {}, _('Blocked addresses')),
			E('div', { 'id': 'k-bans-wrap' }, bansTable(res[2], this.unban.bind(this)))
		]);
		var polls = 0;
		poll.add(function() { return self.refresh(++polls % 6 === 0); }, 10);
		return view;
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
