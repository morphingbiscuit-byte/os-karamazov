# SPDX-License-Identifier: BSD-2-Clause
#
# LuCI pages for Karamazov: an overview with findings and blocks, and a
# settings form over /etc/config/karamazov.

include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for Karamazov
LUCI_DESCRIPTION:=Overview of findings, blocks and self-learning state, and a settings page for Karamazov.
LUCI_DEPENDS:=+luci-base +karamazov
LUCI_PKGARCH:=all

PKG_VERSION:=2.4.0
PKG_RELEASE:=1
PKG_LICENSE:=BSD-2-Clause
# luci.mk takes the maintainer from LUCI_MAINTAINER and leaves the release number out of
# LuCI package versions (luci-app-karamazov_1.4.0_all.ipk).
LUCI_MAINTAINER:=os-karamazov <226322058+morphingbiscuit-byte@users.noreply.github.com>

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
