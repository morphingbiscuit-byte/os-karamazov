# Root build, test, hygiene, staging, and packaging Makefile for os-karamazov.
# Requires GNU make (use `make` on Linux, `gmake` on FreeBSD).
# Optional tuned build for x86-64-v3 CPUs (AVX2/FMA, most Intel and AMD CPUs since 2015):
#   gmake OPT_FLAGS="-O3 -march=x86-64-v3 -flto" pkg
# Generic environments default safely to -O2.

CC ?= cc
PYTHON ?= python3
BASH ?= bash
HAVE_NDPI ?= 0
PROFILE ?= generic

# PROFILE maps onto build_pkg.sh's --cpu profiles so build.json names the target really used.
ifeq ($(PROFILE),x86-64-v3)
OPT_FLAGS ?= -O3 -march=x86-64-v3 -flto
CPU_PROFILE := v3
else ifeq ($(PROFILE),v3)
OPT_FLAGS ?= -O3 -march=x86-64-v3 -flto
CPU_PROFILE := v3
else ifeq ($(PROFILE),v2)
OPT_FLAGS ?= -O2 -march=x86-64-v2
CPU_PROFILE := v2
else ifeq ($(PROFILE),generic)
OPT_FLAGS ?= -O2
CPU_PROFILE := generic
else
$(error Unknown PROFILE '$(PROFILE)' (use generic, v2, v3 or x86-64-v3))
endif

BUILD_DIR ?= build
STAGE_DIR ?= $(CURDIR)/$(BUILD_DIR)/stage
DIST_DIR ?= $(CURDIR)/dist
MODEL_OUT ?= $(STAGE_DIR)/var/db/karamazov/models/factory-default.karamazovml

.PHONY: all build-dpid build-ml export-ml test hygiene stage pkg clean

all: build-dpid build-ml

build-dpid:
	$(MAKE) -C daemon/karamazov-dpid CC="$(CC)" HAVE_NDPI="$(HAVE_NDPI)" CFLAGS="$(OPT_FLAGS)"

build-ml:
	$(MAKE) -C daemon/karamazov-ml CC="$(CC)" CFLAGS="$(OPT_FLAGS)"
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
		-fPIC -shared $(OPT_FLAGS) -Idaemon/karamazov-ml \
		daemon/karamazov-ml/karamazov_ml.c -Wl,-z,relro,-z,now -lm \
		-o $(BUILD_DIR)/libkaramazov_ml.so

export-ml:
	@mkdir -p $(dir $(MODEL_OUT))
	$(PYTHON) daemon/karamazov-ml/train_karamazov_ml.py --output $(MODEL_OUT)

hygiene:
	$(PYTHON) tests/hygiene.py

test: hygiene
	$(MAKE) -C daemon/karamazov-dpid CC="$(CC)" HAVE_NDPI="$(HAVE_NDPI)" test
	$(MAKE) -C daemon/karamazov-ml CC="$(CC)" test
	$(PYTHON) -B -m unittest discover -s tests -p "test_*.py" -v

stage: build-dpid build-ml
	USE_PREBUILT=1 STAGE_ONLY=1 CPU_PROFILE="$(CPU_PROFILE)" OPT_FLAGS="$(OPT_FLAGS)" HAVE_NDPI="$(HAVE_NDPI)" STAGE_DIR="$(STAGE_DIR)" DIST_DIR="$(DIST_DIR)" $(BASH) deploy/build_pkg.sh --stage-only

pkg: build-dpid build-ml
	USE_PREBUILT=1 CPU_PROFILE="$(CPU_PROFILE)" OPT_FLAGS="$(OPT_FLAGS)" HAVE_NDPI="$(HAVE_NDPI)" STAGE_DIR="$(STAGE_DIR)" DIST_DIR="$(DIST_DIR)" $(BASH) deploy/build_pkg.sh

clean:
	$(MAKE) -C daemon/karamazov-dpid clean
	$(MAKE) -C daemon/karamazov-ml clean
	rm -rf -- "$(BUILD_DIR)" "$(DIST_DIR)"
