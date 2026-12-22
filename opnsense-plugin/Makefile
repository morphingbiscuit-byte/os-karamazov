# OPNsense plugins-framework compatible Makefile for os-karamazov (FreeBSD make).
# Inside an opnsense/plugins ports tree (e.g. security/karamazov), Mk/plugins.mk
# supplies all packaging targets. Standalone FreeBSD builds fall back to the
# guarded stage / install / plist / clean targets below.

PLUGIN_NAME=		karamazov
PLUGIN_VERSION=		1.0.0
PLUGIN_REVISION=	0
PLUGIN_COMMENT=		Active DPI, Zero-Day ML, Behavioral Heuristics, and Active AV NGFW for OPNsense
PLUGIN_MAINTAINER=	karamazov-maintainers@example.invalid
PLUGIN_DEPENDS=		suricata py313-sqlite3 py313-yara clamav ndpi

.if exists(../../Mk/plugins.mk)
.include "../../Mk/plugins.mk"
.else

LOCALBASE?=		/usr/local
DESTDIR?=
STAGE_DIR?=		../build/stage

.PHONY: all stage install plist clean

all: stage

stage:
	mkdir -p "${STAGE_DIR}${LOCALBASE}/etc/inc/plugins.inc.d"
	mkdir -p "${STAGE_DIR}${LOCALBASE}/etc/rc.d"
	mkdir -p "${STAGE_DIR}${LOCALBASE}/opnsense"
	cp src/etc/inc/plugins.inc.d/karamazov.inc "${STAGE_DIR}${LOCALBASE}/etc/inc/plugins.inc.d/karamazov.inc"
	chmod 0644 "${STAGE_DIR}${LOCALBASE}/etc/inc/plugins.inc.d/karamazov.inc"
	for rc in src/etc/rc.d/karamazov_*; do \
		cp "$$rc" "${STAGE_DIR}${LOCALBASE}/etc/rc.d/"; \
		chmod 0755 "${STAGE_DIR}${LOCALBASE}/etc/rc.d/$$(basename "$$rc")"; \
	done
	mkdir -p "${STAGE_DIR}${LOCALBASE}/libexec/karamazov"
	cp src/libexec/karamazov/service-user.sh "${STAGE_DIR}${LOCALBASE}/libexec/karamazov/service-user.sh"
	chmod 0644 "${STAGE_DIR}${LOCALBASE}/libexec/karamazov/service-user.sh"
	cp -R src/opnsense/. "${STAGE_DIR}${LOCALBASE}/opnsense/"
	find "${STAGE_DIR}${LOCALBASE}/opnsense" -type d -name "__pycache__" -exec rm -rf {} +
	find "${STAGE_DIR}${LOCALBASE}/opnsense" -type f -name "*.pyc" -delete
	find "${STAGE_DIR}${LOCALBASE}/opnsense/scripts/OPNsense/Karamazov" -type f -name "*.py" -exec chmod 0755 {} \;

install: stage
	mkdir -p "${DESTDIR}${LOCALBASE}"
	cp -R "${STAGE_DIR}${LOCALBASE}/." "${DESTDIR}${LOCALBASE}/"

plist:
	@cd src && find etc libexec opnsense -type f | LC_ALL=C sort | sed 's|^|${LOCALBASE}/|'

clean:
	@echo "Use root gmake clean or remove ${STAGE_DIR}"

.endif
