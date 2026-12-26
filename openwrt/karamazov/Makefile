# SPDX-License-Identifier: BSD-2-Clause
#
# Karamazov for OpenWrt 22.03 and later. The repository root is the package feed:
#   src-git karamazov https://github.com/morphingbiscuit-byte/os-karamazov.git
# and the package builds from the daemon sources in this same repository.

include $(TOPDIR)/rules.mk

PKG_NAME:=karamazov
PKG_VERSION:=2.7.0
PKG_RELEASE:=1

PKG_LICENSE:=BSD-2-Clause
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=os-karamazov <226322058+morphingbiscuit-byte@users.noreply.github.com>

include $(INCLUDE_DIR)/package.mk

KARAMAZOV_SRC ?= $(CURDIR)/../..
LIBEXEC := /usr/libexec/karamazov

HEURISTICS_MODULES := engine.py detectors.py flow_rules.py login_rules.py attack_memory.py stealth_rules.py incidents.py marks.py responder.py zones.py intel.py sources.py
ML_MODULES := live_model.py adaptive_model.py training_share.py model_manager.py train_karamazov_ml.py
SCRIPT_MODULES := update_feeds.py feed_guard.py isolate.py dns_blocklist.py query_db.py false_alarms.py notifier.py drop_root.py
SCRIPT_DATA := feeds_manifest.json guard_domains.txt
PLUGIN_SCRIPTS := $(KARAMAZOV_SRC)/opnsense-plugin/src/opnsense/scripts/OPNsense/Karamazov

define Package/karamazov
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Firewall
  TITLE:=Behaviour-based threat detection and blocking
  URL:=https://github.com/morphingbiscuit-byte/os-karamazov
  PKGARCH:=all
  DEPENDS:=+python3-light +python3-logging +python3-sqlite3 \
	+python3-urllib +python3-openssl +firewall4 +conntrack +ca-bundle
  USERID:=karamazov=4466:karamazov=4466
endef

define Package/karamazov/description
  Watches finished connections (conntrack), DNS questions (dnsmasq) and, with
  karamazov-dpid, application traffic, scores behaviour such as beaconing,
  scanning, exfiltration and DGA lookups, and blocks offending addresses in an
  nftables table of its own that runs before firewall4. Also loads keyless
  threat feeds into nftables and dnsmasq. Starts off and in monitor mode.
  Needs about 25 MB of storage for Python and 256 MB of RAM or more.
endef

define Package/karamazov/conffiles
/etc/config/karamazov
/etc/config/karamazov_notify
/etc/karamazov/dpi-policy.conf
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Configure
endef

# The factory anomaly model is trained from fixed synthetic data: same input, same file.
define Build/Compile
	python3 $(KARAMAZOV_SRC)/daemon/karamazov-ml/train_karamazov_ml.py \
		--output $(PKG_BUILD_DIR)/factory-default.karamazovml
endef

define Package/karamazov/install
	$(INSTALL_DIR) $(1)$(LIBEXEC)/enforcer $(1)$(LIBEXEC)/heuristics \
		$(1)$(LIBEXEC)/karamazov-ml $(1)$(LIBEXEC)/scripts
	$(INSTALL_DATA) $(addprefix $(KARAMAZOV_SRC)/daemon/karamazov-enforcer/,karamazov_enforcer.py own_addresses.py) $(1)$(LIBEXEC)/enforcer/
	$(INSTALL_DATA) $(addprefix $(KARAMAZOV_SRC)/daemon/karamazov-heuristics/,$(HEURISTICS_MODULES)) \
		$(1)$(LIBEXEC)/heuristics/
	$(INSTALL_DATA) $(addprefix $(KARAMAZOV_SRC)/daemon/karamazov-ml/,$(ML_MODULES)) $(1)$(LIBEXEC)/karamazov-ml/
	$(INSTALL_DATA) $(addprefix $(PLUGIN_SCRIPTS)/,$(SCRIPT_MODULES) $(SCRIPT_DATA)) $(1)$(LIBEXEC)/scripts/
	$(INSTALL_DATA) ./files/lib/dnsmasq_blocklist.py $(1)$(LIBEXEC)/scripts/
	$(INSTALL_DATA) ./files/lib/karamazov_openwrt.py $(1)$(LIBEXEC)/

	$(INSTALL_DIR) $(1)/usr/share/karamazov
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/factory-default.karamazovml $(1)/usr/share/karamazov/

	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/config $(1)/etc/uci-defaults $(1)/etc/karamazov $(1)/etc/capabilities $(1)/etc/seccomp $(1)/lib/upgrade/keep.d
	$(INSTALL_BIN) ./files/usr/sbin/karamazov $(1)/usr/sbin/
	$(INSTALL_BIN) ./files/etc/init.d/karamazov $(1)/etc/init.d/
	$(INSTALL_DATA) ./files/etc/capabilities/*.json $(1)/etc/capabilities/
	$(INSTALL_DATA) ./files/etc/seccomp/karamazov.json $(1)/etc/seccomp/
	$(INSTALL_CONF) ./files/etc/config/karamazov ./files/etc/config/karamazov_notify $(1)/etc/config/
	$(INSTALL_DATA) ./files/etc/karamazov/dpi-policy.conf $(1)/etc/karamazov/
	$(INSTALL_DATA) ./files/lib/upgrade/keep.d/karamazov $(1)/lib/upgrade/keep.d/
	$(INSTALL_BIN) ./files/etc/uci-defaults/90-karamazov $(1)/etc/uci-defaults/
endef

define Package/karamazov/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/karamazov stop >/dev/null 2>&1
# Python's compiled files belong to no package.
find /usr/libexec/karamazov -name __pycache__ -exec rm -rf {} + 2>/dev/null
nft delete table inet karamazov >/dev/null 2>&1
if ls /tmp/dnsmasq*.d/karamazov-dnsbl.conf >/dev/null 2>&1; then
	rm -f /tmp/dnsmasq*.d/karamazov-dnsbl.conf
	/etc/init.d/dnsmasq restart >/dev/null 2>&1
fi
if [ -f /etc/crontabs/root ]; then
	sed -i '/# karamazov/d' /etc/crontabs/root
	/etc/init.d/cron reload >/dev/null 2>&1
fi
exit 0
endef

$(eval $(call BuildPackage,karamazov))
