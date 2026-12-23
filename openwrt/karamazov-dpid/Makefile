# SPDX-License-Identifier: BSD-2-Clause
#
# Deep packet inspection for Karamazov on OpenWrt. Needs nDPI 4.8 or later, which means
# OpenWrt 23.05 and later (22.03 ships nDPI 4.0; the core karamazov package still works there).

include $(TOPDIR)/rules.mk

PKG_NAME:=karamazov-dpid
PKG_VERSION:=2.4.0
PKG_RELEASE:=1

PKG_LICENSE:=BSD-2-Clause
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=os-karamazov <226322058+morphingbiscuit-byte@users.noreply.github.com>

include $(INCLUDE_DIR)/package.mk

KARAMAZOV_SRC ?= $(CURDIR)/../..

define Package/karamazov-dpid
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Firewall
  TITLE:=Karamazov deep packet inspection (nDPI)
  URL:=https://github.com/morphingbiscuit-byte/os-karamazov
  DEPENDS:=+karamazov +libndpi +libpcap
endef

define Package/karamazov-dpid/description
  Classifies applications with nDPI on the interfaces you choose, reads TLS server names
  and (with nDPI 5) JA4 fingerprints, applies /etc/karamazov/dpi-policy.conf
  and sends what it finds to the Karamazov engine. Turn it on with
  "uci set karamazov.main.dpi=1". Best on 512 MB+ multi-core routers.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(KARAMAZOV_SRC)/daemon/karamazov-dpid/*.c $(KARAMAZOV_SRC)/daemon/karamazov-dpid/*.h \
		$(KARAMAZOV_SRC)/daemon/karamazov-dpid/Makefile \
		$(wildcard $(KARAMAZOV_SRC)/daemon/karamazov-dpid/rust-parser.a) $(PKG_BUILD_DIR)/
endef

define Build/Configure
endef

define Build/Compile
	$(MAKE) -C $(PKG_BUILD_DIR) karamazov-dpid \
		CC="$(TARGET_CC)" \
		HAVE_NDPI=1 \
		WARN_CFLAGS="-std=c11 -Wall -Wextra" \
		CFLAGS="$(TARGET_CFLAGS)" \
		CPPFLAGS="$(TARGET_CPPFLAGS)" \
		NDPI_INC="-I$(STAGING_DIR)/usr/include/ndpi -I$(STAGING_DIR)/usr/include" \
		LDFLAGS="$(TARGET_LDFLAGS) -pie -Wl,-z,relro,-z,now"
endef

define Package/karamazov-dpid/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/karamazov-dpid $(1)/usr/sbin/
endef

# The service starts dpid only when the program is there, so it has to look again after an installation.
define Package/karamazov-dpid/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/karamazov enabled && /etc/init.d/karamazov restart
exit 0
endef

$(eval $(call BuildPackage,karamazov-dpid))
