'use strict';
'require view';
'require form';
'require uci';
'require tools.widgets as widgets';
'require rpc';
'require ui';

var callPreview = rpc.declare({ object: 'luci.karamazov', method: 'training_preview', expect: { '': {} } });
var callDelete = rpc.declare({ object: 'luci.karamazov', method: 'training_delete', expect: { '': {} } });
var callJoin = rpc.declare({ object: 'luci.karamazov', method: 'training_join', params: [ 'code' ], expect: { '': {} } });

function closeButton() {
	return E('div', { 'class': 'right' }, E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Close')));
}

function told(title, res, good) {
	ui.showModal(title, [ E('p', {}, res.ok ? good : (res.error || _('The request failed.'))), closeButton() ]);
}

function showReport() {
	return callPreview().then(function(res) {
		var text = !res.ok ? (res.error || _('The report could not be read.')) :
			!res.report ? _('Nothing has been collected. The first rows come after a day of learning.') :
			res.ready ? _('This report is sent next.') :
			_('This is what the oldest day would send now. It waits about %s more days for your marks.').format(res.days_left);
		if (res.report)
			text += ' ' + _('With it goes a secret that proves later messages come from the same router number.');
		if (res.ok && !res.server)
			text += ' ' + _('This version has no server for training data, so nothing leaves the router.');
		ui.showModal(_('What is sent'), [
			E('p', {}, text),
			res.report ? E('pre', { 'style': 'max-height:50vh;overflow:auto' }, JSON.stringify(res.report, null, 2)) : '',
			closeButton()
		]);
	});
}

function deleteData() {
	if (!confirm(_('Delete all training data here and on the server? An invitation is given up too.')))
		return Promise.resolve();
	return callDelete().then(function(res) {
		told(_('Delete my data'), res, res.status === 'working'
			? _('Deleted on this router. The server has not answered yet. Press the button again in a few minutes to see whether it did.')
			: _('Your training data was deleted. The server finishes within two days, or two weeks when unusually many ask at once.'));
	});
}

function useCode() {
	var code = document.getElementById('k-training-code').value.trim();
	return callJoin(code).then(function(res) { told(_('Invitation'), res, _('The invitation was accepted.')); });
}

var callTest = rpc.declare({ object: 'luci.karamazov', method: 'test_notify', expect: { '': {} } });
var callFeeds = rpc.declare({ object: 'luci.karamazov', method: 'feeds', expect: { '': {} } });

// Each score must be at least as high as the one before it.
function notBelow(option, other, fallback, text) {
	option.validate = function(section_id, value) {
		var before = this.section.formvalue(section_id, other) || fallback;
		return +(value || this.placeholder) >= +before ? true : text;
	};
}

return view.extend({
	load: function() {
		// Without the names, an ID can still be typed.
		return Promise.all([ callFeeds().catch(function() { return {}; }), uci.load('karamazov'),
			// A user who may only look is refused this file. The other settings are shown all the same.
			uci.load('karamazov_notify').then(function() { return true; }, function() { return false; }) ]);
	},

	render: function(data) {
		var feeds = data[0];
		var m, s, o;

		m = new form.Map('karamazov', _('Karamazov settings'),
			_('Start in Monitor mode and watch the Overview page for a few days. Switch to Enforce when the findings look right for your network.'));

		if (data[2])
			m.chain('karamazov_notify');

		s = m.section(form.NamedSection, 'main', 'karamazov');
		s.tab('general', _('General'));
		s.tab('watch', _('What to watch'));
		s.tab('blocking', _('Blocking'));
		s.tab('dns', _('DNS blocking'));
		s.tab('feeds', _('Feeds and lists'));
		s.tab('notify', _('Notifications'));
		s.tab('training', _('Training data'));

		o = s.taboption('general', form.Flag, 'enabled', _('Enable'));
		o.rmempty = false;

		o = s.taboption('general', form.ListValue, 'mode', _('Mode'),
			_('Monitor records what it finds and what it would have blocked. Enforce also blocks: what is on the threat lists and your own lists, and any other address only when two different kinds of evidence point at it. The Blocking tab has a further exception that is off.'));
		o.value('monitor', _('Monitor (records only)'));
		o.value('enforce', _('Enforce (blocks)'));
		o.default = 'monitor';

		o = s.taboption('general', form.Flag, 'ml_adaptive', _('Watch every device for unusual behaviour'),
			_('Learns how each device normally behaves and keeps learning. It stays quiet for the first 24 hours, then aims for about one alert a day for the whole network. Its findings only raise alerts, never blocks. A device that was already infected during the first day looks normal to it. Addresses are stored hashed.'));
		o.default = '1';

		o = s.taboption('general', form.Flag, 'ml_self_learning', _('Learn what normal traffic looks like here'),
			_('Collects about 2000 ordinary connections over at least a day, then trains an anomaly model once a day. A new model is used only if it raises false alarms on under 5% of held-back normal traffic and catches at least 80% of planted anomalies. Its findings only raise alerts, never blocks. Addresses are stored hashed.'));

		o = s.taboption('watch', form.Flag, 'flow_events', _('Finished connections'),
			_('Reads each finished connection from conntrack: beaconing, scanning and large uploads show up here.'));
		o.default = '1';

		o = s.taboption('watch', form.Value, 'max_devices', _('Most devices to learn'),
			_('0 chooses from the RAM: 64 below 512 MB, up to 1024 at 4 GB. Devices beyond the limit are still checked against threat lists, but not for unusual behaviour.'));
		o.datatype = 'range(0,1024)';
		o.placeholder = '0';

		o = s.taboption('watch', form.Flag, 'dns_events', _('DNS questions'),
			_('Reads the dnsmasq query log for random-looking or very long names. Also turn on "Log queries" under Network > DHCP and DNS.'));

		o = s.taboption('watch', form.Flag, 'dpi', _('Deep packet inspection'),
			_('Needs the karamazov-dpid package. Uses more CPU; best on routers with 512 MB of RAM or more.'));

		o = s.taboption('watch', widgets.DeviceSelect, 'dpi_interface', _('Inspect on'),
			_('One or more network adapters, 16 at most. Choose those of your own networks, such as br-lan and the one for guests: on the internet side every device looks like the router. Do not choose a bridge together with its ports, or connections are reported twice. This choice is for packet inspection only: connections, DNS questions and block lists always cover every network. Use Zones below to treat a network differently.'));
		o.multiple = true;
		o.rmempty = false;
		o.validate = function(section_id, value) {
			return L.toArray(value).length > 16 ? _('Choose 16 at most') : true;
		};
		o.depends('dpi', '1');
		o.noaliases = true;
		o.default = 'br-lan';

		o = s.taboption('watch', form.ListValue, 'ips', _('Intrusion prevention'),
			_('Needs the karamazov-ips package. Compares the first packets of each connection with rules for known attacks. Prevent holds these packets until they were read and cuts off a connection with an attack. It needs the mode Enforce; in Monitor it only detects.'));
		o.value('off', _('Off'));
		o.value('detect', _('Detect (reads copies, no delay)'));
		o.value('prevent', _('Prevent (cuts off attacks)'));
		o.default = 'off';

		o = s.taboption('watch', form.Value, 'ips_memory', _('Memory for connection contents (MB)'));
		o.datatype = 'range(1,256)';
		o.placeholder = '4';
		o.depends('ips', 'detect');
		o.depends('ips', 'prevent');

		o = s.taboption('watch', form.DynamicList, 'ips_exception', _('Report only, never cut off'),
			_('Addresses or networks, 64 at most. Attacks in their connections are reported, but the connections are not cut off. Use it for a server of yours that receives texts about attacks, such as a log collector. An address on the internet counts only after it has shown that it is not made up.'));
		o.datatype = 'or(ipaddr, cidr)';
		o.depends('ips', 'prevent');

		o = s.taboption('watch', form.DynamicList, 'ips_disabled_rule', _('Rules that are not used'),
			_('The number of the rule, as a finding shows it. For a rule that keeps reporting something harmless.'));
		o.datatype = 'range(1,999999999)';
		o.depends('ips', 'detect');
		o.depends('ips', 'prevent');

		o = s.taboption('blocking', form.Value, 'alert_threshold', _('Alert at score'),
			_('Each finding has a score from 1 to 100. The higher it is, the more certain and serious the finding.'));
		o.datatype = 'range(1,100)';
		o.placeholder = '40';

		o = s.taboption('blocking', form.Value, 'ban_short_threshold', _('Short block at score'));
		o.datatype = 'range(1,100)';
		o.placeholder = '70';
		notBelow(o, 'alert_threshold', '40', _('Must be at least the score for an alert'));

		o = s.taboption('blocking', form.Value, 'ban_long_threshold', _('Long block at score'));
		o.datatype = 'range(1,100)';
		o.placeholder = '90';
		notBelow(o, 'ban_short_threshold', '70', _('Must be at least the score for a short block'));

		o = s.taboption('blocking', form.Value, 'short_ban_ttl', _('Short block length (seconds)'));
		o.datatype = 'range(60,86400)';
		o.placeholder = '900';

		o = s.taboption('blocking', form.Value, 'long_ban_ttl', _('Long block length (seconds)'));
		o.datatype = 'range(3600,2592000)';
		o.placeholder = '86400';

		o = s.taboption('blocking', form.Flag, 'allow_internal_ban', _('Allow blocking devices on my network'),
			_('Off: only outside addresses are ever blocked.'));

		o = s.taboption('blocking', form.Flag, 'block_behaviour', _('Block password guessing and floods on behaviour alone'),
			_('Off: they are only reported. On: Enforce also blocks fast password guessing from the internet and the target of a very large flood from your network without a second kind of evidence. This can shut out an innocent address for 15 minutes or longer, for example one from which a script opens many short SSH connections.'));
		o.default = '0';

		o = s.taboption('blocking', form.DynamicList, 'protected_net', _('Never block'),
			_('These addresses are never blocked and may talk to any address. A device of yours in this list still cannot be called from a blocked address. The router itself, its DNS servers and its gateways are protected automatically.'));
		o.datatype = 'ipaddr';

		o = s.taboption('dns', form.ListValue, 'dns_blocking', _('DNS blocking'),
			_('Blocked names get "does not exist" from dnsmasq. Works only in Enforce mode.'));
		o.value('off', _('Off'));
		o.value('custom', _('My list only'));
		o.value('all', _('My list and the domain feeds'));
		o.default = 'off';

		o = s.taboption('dns', form.DynamicList, 'dns_allowlist', _('Always allow'),
			_('These names and their subdomains always resolve, even if a feed lists them.'));
		o.datatype = 'hostname';

		o = s.taboption('dns', form.Value, 'dns_max_domains', _('Most domains to block'),
			_('dnsmasq needs about 15 MB of memory for 200000. What is over the limit is left out.'));
		o.datatype = 'range(1000,1000000)';
		o.placeholder = '200000';

		o = s.taboption('feeds', form.Value, 'feeds_interval_hours', _('Update feeds every (hours)'));
		o.datatype = 'range(1,23)';
		o.placeholder = '12';

		o = s.taboption('feeds', form.Flag, 'include_opt_in', _('Also use opt-in feeds'),
			_('Larger or stricter lists that can block more than you expect.'));

		o = s.taboption('feeds', form.DynamicList, 'disabled_feed', _('Turn off these feeds'),
			_('Choose from the list. A saved change is downloaded and used within a few minutes.'));
		(feeds.id || []).forEach(function(id, i) {
			o.value(id, (feeds.name || [])[i] || id);
		});

		o = s.taboption('feeds', form.DynamicList, 'block_ip', _('My blocked addresses'),
			_('Addresses or networks on the internet. Private ones, such as 192.168.1.20, are left out.'));
		o.datatype = 'ipaddr';

		o = s.taboption('feeds', form.DynamicList, 'block_domain', _('My blocked domains'));
		o.datatype = 'hostname';

		o = s.taboption('training', form.Flag, 'ml_share_training', _('Do you want to share training data?'),
			_('Off by default. The device model sums up each device in 25 numbers, for example how many connections it made and how regularly. When this is on, 128 of these rows and the counts of each rule go to the project once a day, to train a better model for everyone. With them go a random router number, replaced about every half year, the version and platform, and rough sizes: memory, devices and days learned. A day is sent three days after it ended, so that your false alarm marks can go with it. Never sent: addresses, domain or device names, contents, files or clock times. The rows are not called anonymous, because a rare pattern of use could in theory be recognised. The receiver is run by morphingbiscuit-byte (https://github.com/morphingbiscuit-byte), who also answers questions. Needs "Watch every device for unusual behaviour".'));
		o.default = '0';

		o = s.taboption('training', form.DummyValue, '_training', _('Your data'));
		o.renderWidget = function() {
			return E('div', {}, [
				E('button', { 'class': 'btn cbi-button', 'click': ui.createHandlerFn(this, showReport) }, _('Show what is sent')), ' ',
				E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': ui.createHandlerFn(this, deleteData) }, _('Delete my data'))
			]);
		};

		o = s.taboption('training', form.DummyValue, '_invitation', _('Invitation code'),
			_('Only if you received one from the project. Using it sends the code and the random number of this router to the server at once, also while sharing is off.'));
		o.renderWidget = function() {
			return E('div', {}, [
				E('input', { 'id': 'k-training-code', 'class': 'cbi-input-text', 'type': 'text', 'maxlength': 40, 'autocomplete': 'off' }), ' ',
				E('button', { 'class': 'btn cbi-button', 'click': ui.createHandlerFn(this, useCode) }, _('Use code'))
			]);
		};

		if (data[2]) {
			o = s.taboption('notify', form.Value, 'notify_url', _('Send messages to'),
				_('An https address that gets a short message when something serious is found, at most every five minutes. Empty: off. The message leaves your network. For notices on a phone, install the ntfy app, choose a long topic name that nobody can guess, and enter https://ntfy.sh/ followed by that name. Users who may only look at these pages do not see it.'));
			o.placeholder = 'https://ntfy.sh/...';
			// In a file of its own: whoever knows the address can read the messages, so read-only users do not get it.
			o.uciconfig = 'karamazov_notify';
			o.validate = function(section_id, value) {
				return !value || /^(?=.{1,500}$)https:\/\/([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?([\/?#][^\x00-\x20"<>\\\x7f-\uffff]*)?$/.test(value) ? true :
					_('Use an https:// address of at most 500 characters, without a user name, spaces or accented letters');
			};
		}

		o = s.taboption('notify', form.ListValue, 'notify_format', _('Kind of message'));
		o.value('text', _('Plain text (ntfy)'));
		o.value('json', _('JSON (Slack, Mattermost; Discord with /slack at the end of the address)'));
		o.default = 'text';

		o = s.taboption('notify', form.Value, 'notify_score', _('From score'));
		o.datatype = 'range(1,100)';
		o.placeholder = '70';

		o = s.taboption('notify', form.Flag, 'notify_details', _('Include addresses'),
			_('Off: the message has only the kind and the score of each finding. On: also the device, the other address and what happened. On a public server others may be able to read it.'));
		o.default = '0';

		o = s.taboption('notify', form.Button, '_test', _('Test'),
			_('Uses the saved settings, so choose Save & Apply first.'));
		o.inputtitle = _('Send a test message');
		o.onclick = function() {
			return callTest().then(function(res) {
				ui.addNotification(null, E('p', {}, [ res && res.ok ? _('The test message was sent.') :
					_('The test message was not sent.') + ' ' + ((res || {}).error || '') ]), res && res.ok ? 'info' : 'warning');
			});
		};

		s = m.section(form.GridSection, 'zone', _('Zones'),
			_('A different mode for part of your network, for example Enforce for guests and Monitor for everything else. Choose the interfaces, or type networks, or both. A zone can block only while the mode at the top is Enforce. Off hides what is found about devices of that zone and blocks nothing because of it. The threat lists, your own block lists and intrusion prevention apply to every network.'));
		s.anonymous = true;
		s.addremove = true;
		s.nodescriptions = true;

		o = s.option(form.Value, 'name', _('Name'));
		o.validate = function(section_id, value) {
			return /^[A-Za-z][A-Za-z0-9_]{0,15}$/.test(value) ? true :
				_('Use 1 to 16 letters, digits or underscores, starting with a letter');
		};
		o.rmempty = false;

		o = s.option(form.ListValue, 'mode', _('Mode'));
		o.value('disabled', _('Off'));
		o.value('monitor', _('Monitor'));
		o.value('enforce', _('Enforce'));
		o.default = 'monitor';
		o.textvalue = function(section_id) {
			return { disabled: _('Off'), enforce: _('Enforce') }[this.cfgvalue(section_id)] || _('Monitor');
		};

		o = s.option(widgets.NetworkSelect, 'interface', _('Interfaces'));
		o.multiple = true;

		o = s.option(form.DynamicList, 'network', _('Networks'));
		o.datatype = 'cidr';

		s = m.section(form.GridSection, 'feed', _('My feeds'),
			_('Your own lists, downloaded over HTTPS with the same checks as the built-in feeds.'));
		s.anonymous = true;
		s.addremove = true;

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';

		o = s.option(form.Value, 'name', _('Name'));
		o.datatype = 'and(uciname,maxlength(32))';
		o.rmempty = false;

		o = s.option(form.Value, 'url', _('URL'));
		o.validate = function(section_id, value) {
			if (value && !/^https:\/\/\S+$/.test(value))
				return _('Use an https:// address');
			return true;
		};
		o.rmempty = false;

		o = s.option(form.ListValue, 'type', _('Contains'));
		o.value('ip', _('IP addresses'));
		o.value('domain', _('Domains'));

		return m.render();
	}
});
