# SPDX-License-Identifier: BSD-2-Clause
#
# Intrusion prevention for Karamazov on OpenWrt. The program is written in Rust and compiled before the package is
# built, by deploy/build_rust_ips.sh, for the processors that Rust has a ready standard library for.

include $(TOPDIR)/rules.mk

PKG_NAME:=karamazov-ips
PKG_VERSION:=2.6.1
PKG_RELEASE:=1

PKG_LICENSE:=BSD-2-Clause
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=os-karamazov <226322058+morphingbiscuit-byte@users.noreply.github.com>

include $(INCLUDE_DIR)/package.mk

define Package/karamazov-ips
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Firewall
  TITLE:=Karamazov intrusion detection and prevention
  URL:=https://github.com/morphingbiscuit-byte/os-karamazov
  DEPENDS:=@(x86_64||aarch64||arm) +karamazov +kmod-nft-queue +kmod-nfnetlink-queue +kmod-nfnetlink-log
endef

define Package/karamazov-ips/description
  Compares the first packets of each connection with rules for known attacks
  on routers, cameras, storage and web servers, in the rule language of
  Suricata. Reads copies (detect) or holds the packets and cuts off a
  connection with an attack (prevent). Turn it on with
  "uci set karamazov.main.ips=detect". Your own rules go into
  /etc/karamazov/ips-local.rules.
endef

define Package/karamazov-ips/conffiles
/etc/karamazov/ips-local.rules
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./files/* $(PKG_BUILD_DIR)/
	[ -f $(PKG_BUILD_DIR)/karamazov-ipsd ] || { echo "run deploy/build_rust_ips.sh $(ARCH_PACKAGES) first"; exit 1; }
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/karamazov-ips/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/share/karamazov $(1)/etc/karamazov
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/karamazov-ipsd $(1)/usr/sbin/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/ips.rules $(1)/usr/share/karamazov/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/ips-local.rules $(1)/etc/karamazov/
endef

# The service starts the program only when it is there, so it has to look again after an installation.
define Package/karamazov-ips/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/karamazov enabled && /etc/init.d/karamazov restart
exit 0
endef

define Package/karamazov-ips/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
[ -x /etc/init.d/karamazov ] && /etc/init.d/karamazov enabled && /etc/init.d/karamazov restart
exit 0
endef

$(eval $(call BuildPackage,karamazov-ips))
