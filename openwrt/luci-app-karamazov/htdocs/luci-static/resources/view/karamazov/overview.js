'use strict';
'require view';
'require rpc';
'require ui';
'require poll';
'require dom';

var callOverview = rpc.declare({ object: 'luci.karamazov', method: 'overview', params: [ 'silenced' ], expect: { '': {} } });
var callFalseAlarm = rpc.declare({ object: 'luci.karamazov', method: 'false_alarm', params: [ 'id', 'value' ], expect: { '': {} } });
var callConfirm = rpc.declare({ object: 'luci.karamazov', method: 'confirm_attack', params: [ 'id', 'value' ], expect: { '': {} } });
var callBan = rpc.declare({ object: 'luci.karamazov', method: 'ban', params: [ 'target', 'seconds' ], expect: { '': {} } });
var callUnban = rpc.declare({ object: 'luci.karamazov', method: 'unban', params: [ 'target' ], expect: { '': {} } });
var callUnsilence = rpc.declare({ object: 'luci.karamazov', method: 'unsilence', params: [ 'id' ], expect: { '': {} } });
var callUpdateFeeds = rpc.declare({ object: 'luci.karamazov', method: 'update_feeds', expect: { '': {} } });

var SERVICE_NAMES = {
	enforcer: _('Blocking'),
	heuristics: _('Behaviour engine'),
	collect: _('Connection and DNS collector'),
	dpid: _('Deep packet inspection'),
	ips: _('Intrusion prevention')
};

// The same names as in notifier.py.
var CHECKS = {
	c2_beacon: _('Regular contact with one server'),
	lateral_recon: _('Scanning or login attempts'),
	exfil_asymmetry: _('Unusually large upload'),
	automated_recon: _('Automated probing of a web server'),
	ml_adaptive_device: _('Unusual for this device'),
	ml_zeroday_flow: _('Unusual connection'),
	threat_intel_domain: _('On a threat list'),
	nrd_nod: _('New or rare domain'),
	dga_dns_tunnel: _('Random-looking names or DNS tunnel'),
	rogue_doh_dot: _('Encrypted DNS past your resolver'),
	ja4_anomaly: _('Unusual TLS fingerprint'),
	ech_tls_downgrade: _('Weak or odd TLS'),
	port_proto_mismatch: _('Unexpected protocol on a port'),
	deception_canary: _('Decoy port touched'),
	av_verdict: _('Malware in a file'),
	ids_alert: _('Known attack pattern'),
	dpi_verdict: _('Application rule')
};

// What setup_notes() in karamazov_openwrt.py found.
var NOTES = {
	enforcer_stopped: _('The blocking service is not running, so nothing can be blocked. The system log says why.'),
	engine_stopped: _('The behaviour engine is not running, so nothing new is found. The system log says why.'),
	nothing_watched: _('Nothing is being watched. Turn on "Finished connections" under What to watch.'),
	dpi_missing: _('Deep packet inspection is on, but the package karamazov-dpid is not installed.'),
	dpi_rules_left_out: _('Lines of /etc/karamazov/dpi-policy.conf that are not used because they are no valid rule (how many, and the number of the first; the system log names each):'),
	ips_missing: _('Intrusion prevention is on, but the package karamazov-ips is not installed.'),
	ips_monitor: _('Intrusion prevention is set to Prevent, but it only detects while the mode is Monitor.'),
	dns_log_off: _('DNS questions are to be watched, but dnsmasq does not log them. Turn on "Log queries" under Network > DHCP and DNS.'),
	dns_monitor: _('DNS blocking does nothing while the mode is Monitor.'),
	zone_monitor: _('A zone is set to Enforce, but it blocks nothing while the mode at the top is Monitor.'),
	zone_names: _('Zones whose name cannot be used. Each keeps its mode, and findings show it under the name after the arrow. Give each zone a name of its own with 1 to 16 letters, digits or underscores:'),
	scores_order: _('The score for a block is lower than the score before it, so the higher one is used for both. Correct the order under Blocking.'),
	lists_left_out: _('Entries of your own block lists that are not used, because they are private, protected or misspelled:'),
	protected_left_out: _('Entries under "Never block" that are not used, because they are no address or network:'),
	dns_list_cut: _('Domains left out because the DNS block list is longer than allowed. Raise "Most domains to block" if there is memory to spare:'),
	model_missing: _('The anomaly model could not be stored, so that check is off. Free some flash memory and restart Karamazov.'),
	feeds_never: _('The threat lists have not been downloaded yet. The first download starts about a minute after Karamazov is turned on.'),
	feeds_failed: _('Threat lists that could not be updated last time; an older copy is used if there is one:')
};

var BAN_ERRORS = {
	blocked_protected: _('This address is protected: it belongs to the router, a DNS server, a gateway or your list of addresses that are never blocked.'),
	blocked_internal_default: _('Only addresses outside your network can be blocked.'),
	invalid_target: _('This is not an address, or the network is too large (at most /24, or /64 for IPv6).'),
	enforcer_unreachable: _('The blocking service is not running.')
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

function settingsLink(text) {
	return E('a', { 'href': L.url('admin/services/karamazov/settings') }, [ text ]);
}

function notice(id, children) {
	return E('div', { 'class': 'alert-message warning', 'id': id }, children);
}

function noteList(notes) {
	return notice('k-notes', [
		E('strong', {}, _('Setup check')),
		E('ul', { 'style': 'margin:0' }, notes.map(function(n) {
			return E('li', {}, [ (NOTES[n.id] || n.id) + ((n.items || []).length ? ' ' + n.items.join(', ') : '') ]);
		})),
		settingsLink(_('Open the settings'))
	]);
}

// Private, local and test networks cannot be blocked, so no button is offered for them.
function onInternet(ip) {
	ip = String(ip || '').toLowerCase();
	if (ip.indexOf(':') >= 0)
		return /^[23]/.test(ip);
	return /^\d+(\.\d+){3}$/.test(ip) &&
		!/^(0|10|127|169\.254|192\.168|172\.(1[6-9]|2\d|3[01])|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])|22[4-9]|2[3-5]\d)\./.test(ip);
}

function withName(ip, names) {
	return names && names[ip] ? ip + ' (' + names[ip] + ')' : ip;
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
	if (action === 'drop_rst')
		return _('Connection cut off');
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
	if (st.ok === false || !('enabled' in st))
		return notice('k-unreadable', [ _('The state of Karamazov could not be read. What is shown below may be old.'),
			st.error ? ' ' + st.error : '' ]);
	var s = st.summary || {};
	var count = function(value) { return st.summary ? value || 0 : '-'; };
	var learn = st.self_learning || {};
	var updated = Date.parse((st.feeds || {}).updated_at_utc || '');
	var learnText = _('Off');
	if (learn.enabled) {
		var last = (learn.last_result || {}).status;
		if (last === 'promoted' || last === 'not_due')
			learnText = _('Learned model in use');
		else if (last === 'rejected')
			learnText = _('Last attempt rejected; the factory model is still in use');
		else
			learnText = _('Collecting normal traffic: %d samples over %s hours').format(learn.samples || 0, String(learn.span_hours || 0)) +
				(learn.addresses < learn.addresses_needed ? '. ' + _('It needs traffic of at least %d addresses and has seen %d, so on a small network it may never start; "Device behaviour" works on any').format(learn.addresses_needed, learn.addresses) : '');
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
			E('span', { 'style': 'color:' + (running ? '#2a7d2a' : st.enabled ? '#b00020' : '#777') }, running ? '\u25cf ' : '\u25cb '),
			SERVICE_NAMES[k] + ': ' + (running ? _('running') : _('stopped'))
		]));
	});

	return E('div', {}, [
		st.enabled ? '' : notice('k-off', [ _('Karamazov is off: nothing is watched and nothing is blocked.'), ' ',
			settingsLink(_('Turn it on in the settings')) ]),
		st.enabled && !st.summary ? notice('k-nosummary', [ _('The findings could not be read, so the numbers below are missing.') ]) : '',
		st.enabled && !st.firewall_table_loaded ? notice('k-nofw', [ _('The firewall table is not loaded, so nothing is blocked. Restart Karamazov under System > Startup.') ]) : '',
		(st.notes || []).length ? noteList(st.notes) : '',
		E('div', { 'style': 'display:flex;flex-wrap:wrap' }, [
			statCard(_('Mode'), modeText, 'k-mode'),
			statCard(_('Findings'), count(s.total_findings), 'k-findings'),
			statCard(_('High severity'), count(s.high_severity), 'k-high'),
			statCard(_('Blocks'), count(s.blocked_actions), 'k-blocks'),
			statCard(_('Would have blocked'), count(s.would_block), 'k-would'),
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
				String((st.feeds || {}).active_feed_count || 0) + ' ' + _('active') +
				(updated ? ', ' + _('updated %s').format(fmtTime(updated / 1000)) : '') ])
		])
	]);
}

function threatsTable(data, names, onMark, onConfirm, onBlock) {
	var rows = (data && data.items) || [];
	var table = E('table', { 'class': 'table', 'id': 'k-threats', 'style': 'overflow-wrap:anywhere' }, [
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
			E('td', { 'class': 'td', 'colspan': 7 }, E('em', {},
				data && data.ok === false ? _('The findings could not be read.') : _('Nothing found yet.')))
		]));
		return table;
	}
	rows.forEach(function(r) {
		var dst = (r.dst_port && String(r.dst_ip).indexOf(':') >= 0 ? '[' + r.dst_ip + ']' : r.dst_ip) + (r.dst_port ? ':' + r.dst_port : '');
		// query_db.py knows which addresses are the owner's. Only a row without its answer is judged here.
		var outside = r.block_target != null ? r.block_target : [ r.dst_ip, r.src_ip ].filter(onInternet)[0];
		if (names && names[r.dst_ip])
			dst += ' (' + names[r.dst_ip] + ')';
		if (r.sni)
			dst += ' (' + r.sni + ')';
		table.appendChild(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td', 'data-title': _('Time') }, [ fmtTime(r.ts) ]),
			E('td', { 'class': 'td', 'data-title': _('Score') }, [ String(r.score) ]),
			E('td', { 'class': 'td', 'data-title': _('Check'), 'title': r.detector }, [ CHECKS[r.detector] || r.detector ]),
			E('td', { 'class': 'td', 'data-title': _('Source') }, [ withName(r.src_ip, names) ]),
			E('td', { 'class': 'td', 'data-title': _('Destination') }, [ dst ]),
			E('td', { 'class': 'td', 'data-title': _('What happened') }, [
				r.summary,
				r.repeats > 1 ? E('div', {}, E('small', {}, [ _('Seen %d times, last %s').format(r.repeats, fmtTime(r.last_ts)) ])) : '',
				r.shown_again ? E('div', {}, E('small', {}, [ (r.shown_again === 'ended'
					? _('Marked as a false alarm on %s; that mark has ended and this still happens')
					: _('Marked as a false alarm on %s; it is now much larger')).format(fmtTime(r.marked_before)) ])) : '',
				r.hint ? E('div', {}, E('small', {}, [ _('Only a hint: this can be ordinary use, and there is no other sign so far. Not counted above') ])) : '',
				r.incident ? E('div', {}, E('small', {}, [ _('Incident') + ' ' + r.incident ])) : ''
			]),
			E('td', { 'class': 'td', 'data-title': _('Action') }, [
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
				}, r.confirmed ? _('Not confirmed') : _('Real attack'))),
				outside ? E('div', {}, E('button', {
					'class': 'btn cbi-button',
					'title': _('Puts the address into the form under Blocked addresses.'),
					'aria-label': _('Block') + ' ' + outside,
					'click': function(ev) { ev.preventDefault(); onBlock(outside); }
				}, _('Block'))) : ''
			])
		]));
	});
	if (data.total > rows.length)
		return E('div', {}, [ table, E('p', { 'id': 'k-more' }, E('small', {}, [
			_('Shown are %d of %d findings: the 50 newest, and older ones with a score of 70 or more, 50 at most.').format(rows.length, data.total) ])) ]);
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
	var table = E('table', { 'class': 'table', 'id': 'k-silenced', 'style': 'overflow-wrap:anywhere' }, [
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
			E('td', { 'class': 'td', 'data-title': _('What is quiet') }, [
				silencedWhat(s),
				E('div', {}, E('small', {}, [ s.kind === 'mark' ? s.summary : _('Learned from marks on %d devices').format(s.devices) ]))
			]),
			E('td', { 'class': 'td', 'data-title': _('Until') }, [ fmtTime(s.until) ]),
			E('td', { 'class': 'td', 'data-title': _('Largest size covered') }, [ silencedLimit(s) ]),
			E('td', { 'class': 'td', 'data-title': _('Times hidden on other devices') }, [ s.kind === 'mark' ? '-' : String(s.hidden || 0) ]),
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
			E('td', { 'class': 'td', 'data-title': _('Address') }, [ b.target ]),
			E('td', { 'class': 'td', 'data-title': _('Reason') }, [ /^manual_/.test(b.reason) ? _('Blocked by hand') : b.reason ]),
			E('td', { 'class': 'td', 'data-title': _('Until') }, [ fmtTime(b.expires_at) ]),
			E('td', { 'class': 'td cbi-section-actions' }, E('button', {
				'class': 'btn cbi-button cbi-button-negative',
				'aria-label': _('Unblock') + ' ' + b.target,
				'click': ui.createHandlerFn(this, function() { return onUnban(b.target); })
			}, _('Unblock')))
		]));
	});
	return table;
}

function banForm(onBan) {
	return E('div', { 'style': 'margin:.5em 0' }, [
		E('label', { 'for': 'k-ban-ip' }, _('Block an address on the internet')), ' ',
		E('input', { 'type': 'text', 'id': 'k-ban-ip', 'class': 'cbi-input-text', 'placeholder': '198.51.100.7', 'maxlength': 49 }), ' ',
		E('select', { 'id': 'k-ban-time', 'class': 'cbi-input-select', 'aria-label': _('For how long') }, [
			E('option', { 'value': '3600' }, _('for 1 hour')),
			E('option', { 'value': '86400', 'selected': 'selected' }, _('for 1 day')),
			E('option', { 'value': '604800' }, _('for 7 days')),
			E('option', { 'value': '2592000' }, _('for 30 days'))
		]), ' ',
		E('button', { 'class': 'btn cbi-button cbi-button-negative', 'click': ui.createHandlerFn(this, onBan) }, _('Block')),
		E('div', {}, E('small', {}, _('Works in Monitor too. To block an address for good, add it under Settings, Feeds and lists (used in Enforce mode).')))
	]);
}

/* The poll asks for the list that rarely changes once a minute. */
function ask(silenced) {
	return L.resolveDefault(callOverview(silenced), {}).then(function(o) {
		// Without an answer everything is "could not be read", never "off" or "nothing found".
		var none = { ok: false };
		return { status: o.status || none, threats: o.threats || none, bans: o.bans || (o.ok ? {} : none), names: o.names || {},
			silenced: silenced ? o.silenced || none : null, answered: !!o.ok };
	});
}

/* Whether somebody is about to use a button in this part of the page, or has marked text in it. */
function inUse(part) {
	var marked = document.getSelection();
	return part.contains(document.activeElement) || !!part.querySelector('button:hover') ||
		!!(marked && !marked.isCollapsed && part.contains(marked.anchorNode));
}

return view.extend({
	load: function() {
		return ask(true);
	},

	/* polled: nobody asked for it, so it leaves alone what somebody is using. */
	refresh: function(silenced, polled) {
		var self = this;
		if (polled && document.hidden)
			return Promise.resolve();
		var put = function(id, content) {
			var part = document.getElementById(id);
			if (polled && inUse(part))
				return false;
			dom.content(part, content);
			return true;
		};
		return ask(silenced).then(function(res) {
			self.enabled = res.status.enabled;
			// The same state again would only be read out again.
			var state = JSON.stringify(res.status);
			if (state !== self.state && put('k-status', renderStatus(res.status)))
				self.state = state;
			// The tables that were read before say more than empty ones.
			if (!res.answered)
				return;
			put('k-threats-wrap', self.threats(res));
			put('k-bans-wrap', bansTable(res.bans, self.unban.bind(self)));
			if (res.silenced)
				put('k-silenced-wrap', silencedTable(res.silenced, self.unsilence.bind(self)));
		});
	},

	threats: function(res) {
		return threatsTable(res.threats, res.names, this.mark.bind(this), this.confirm.bind(this), function(ip) {
			var field = document.getElementById('k-ban-ip');
			field.value = ip;
			field.scrollIntoView({ block: 'center' });
			field.focus();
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

	ban: function() {
		var self = this;
		var field = document.getElementById('k-ban-ip');
		var target = field.value.trim();
		var seconds = +document.getElementById('k-ban-time').value;
		if (!target || /[^0-9A-Fa-f.:\/]/.test(target)) {
			ui.addNotification(null, E('p', {}, BAN_ERRORS.invalid_target), 'warning');
			return Promise.resolve();
		}
		return callBan(target, seconds).then(function(res) {
			if (res && res.ok) {
				field.value = '';
				ui.addNotification(null, E('p', {}, [ _('Blocked %s until %s.').format(res.target, fmtTime(res.expires_at)) ]), 'info');
			}
			else
				ui.addNotification(null, E('p', {}, [ _('Not blocked.') + ' ' +
					(BAN_ERRORS[(res || {}).status] || (res || {}).error || (res || {}).status || '') ]), 'warning');
			return self.refresh(false);
		});
	},

	unban: function(target) {
		var self = this;
		return callUnban(target).then(function(res) {
			if (res && res.ok && res.still_blocked_by)
				ui.addNotification(null, E('p', {}, _('%s is still blocked, because the network %s around it is.').format(target, res.still_blocked_by)), 'warning');
			else if (res && res.ok)
				ui.addNotification(null, E('p', {}, _('Unblocked %s.').format(target)), 'info');
			else
				ui.addNotification(null, E('p', {}, _('Could not unblock %s.').format(target)), 'warning');
			return self.refresh(true);
		});
	},

	updateFeeds: function() {
		if (this.enabled === false) {
			ui.addNotification(null, E('p', {}, [ _('Karamazov is off, so the feeds would not be used.'), ' ', settingsLink(_('Turn it on in the settings')) ]), 'warning');
			return Promise.resolve();
		}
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
		this.enabled = res.status.enabled;
		var view = E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Karamazov')),
			E('div', { 'class': 'cbi-map-descr' }, _('Watches connections and DNS questions for behaviour that looks like malware, scanning or data theft, and records it as incidents. In Enforce mode it also blocks outside addresses when two kinds of evidence agree.')),
			E('div', { 'id': 'k-status', 'role': 'status', 'aria-live': 'polite' }, renderStatus(res.status)),
			E('div', { 'style': 'margin:.5em 0' }, [
				E('button', {
					'class': 'btn cbi-button cbi-button-action',
					'click': ui.createHandlerFn(this, 'updateFeeds')
				}, _('Update feeds now'))
			]),
			E('h3', {}, _('Recent findings')),
			E('div', { 'id': 'k-threats-wrap' }, this.threats(res)),
			E('h3', {}, _('Silenced')),
			E('p', {}, _('What your false alarm marks keep quiet, until when, and up to which size.')),
			E('div', { 'id': 'k-silenced-wrap' }, silencedTable(res.silenced, this.unsilence.bind(this))),
			E('h3', {}, _('Blocked addresses')),
			banForm(this.ban.bind(this)),
			E('div', { 'id': 'k-bans-wrap' }, bansTable(res.bans, this.unban.bind(this)))
		]);
		var polls = 0;
		poll.add(function() { return self.refresh(++polls % 6 === 0, true); }, 10);
		return view;
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
