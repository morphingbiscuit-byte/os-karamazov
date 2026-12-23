CC ?= cc

# Optional x86-64-v3 tuning:
#   make ARCH_TUNE="-march=x86-64-v3"
ARCH_TUNE ?=

HAVE_NDPI ?= 0

WARN_CFLAGS := -std=c11 -Wall -Wextra -Werror
HARDEN_CFLAGS := -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
OPT_CFLAGS := -O3 $(ARCH_TUNE)
CFLAGS ?= $(OPT_CFLAGS)

ALL_CFLAGS := $(WARN_CFLAGS) $(HARDEN_CFLAGS) $(CFLAGS) -I.
LDFLAGS += -pie -Wl,-z,relro,-z,now
LDLIBS := -lm

ifeq ($(HAVE_NDPI),1)
NDPI_INC := $(shell pkg-config --cflags libndpi 2>/dev/null)
ifeq ($(strip $(NDPI_INC)),)
NDPI_INC := -I/usr/local/include/ndpi -I/usr/include/ndpi
endif
# Newer nDPI releases add a licence argument to ndpi_init_detection_module(); 5.0 does not.
# Probe the installed headers once instead of guessing from the version number.
NDPI_LICENSE_ARG ?= $(shell printf '\043include <ndpi_api.h>\nint main(void){(void)ndpi_init_detection_module(0, NDPI_LICENSE_NOT_FOR_PROFIT_LGPL);return 0;}\n' | $(CC) $(NDPI_INC) $(CPPFLAGS) -x c -fsyntax-only - >/dev/null 2>&1 && echo 1 || echo 0)
# nDPI 6 splits struct ndpi_flow_struct into core and metadata parts; probe for that too.
NDPI_FLOW_SPLIT ?= $(shell printf '\043include <ndpi_api.h>\nint main(void){return (int)sizeof(((struct ndpi_flow_struct *)0)->core.risk);}\n' | $(CC) $(NDPI_INC) $(CPPFLAGS) -x c -fsyntax-only - >/dev/null 2>&1 && echo 1 || echo 0)
# nDPI 4.2, which Ubuntu 24.04 ships and the CI test uses, has no input information argument yet.
NDPI_INPUT_INFO ?= $(shell printf '\043include <ndpi_api.h>\nint main(void){(void)ndpi_detection_process_packet(0,0,0,0,0,0);return 0;}\n' | $(CC) $(NDPI_INC) $(CPPFLAGS) -D_DEFAULT_SOURCE -x c -fsyntax-only - >/dev/null 2>&1 && echo 1 || echo 0)
# How nDPI is given an allocator that counts: 2 = one call for all functions (5.0), 1 = a call for each (before), 0 = not.
NDPI_ALLOC ?= $(shell if printf '\043include <ndpi_api.h>\nint main(void){ndpi_set_memory_alloction_functions(0,0,0,0,0,0,0,0);return 0;}\n' | $(CC) $(NDPI_INC) $(CPPFLAGS) -D_DEFAULT_SOURCE -Werror=implicit-function-declaration -x c -fsyntax-only - >/dev/null 2>&1; then echo 2; elif printf '\043include <ndpi_api.h>\nint main(void){set_ndpi_malloc(0);set_ndpi_free(0);set_ndpi_flow_malloc(0);set_ndpi_flow_free(0);return 0;}\n' | $(CC) $(NDPI_INC) $(CPPFLAGS) -D_DEFAULT_SOURCE -Werror=implicit-function-declaration -x c -fsyntax-only - >/dev/null 2>&1; then echo 1; else echo 0; fi)
# nDPI's headers use the BSD types u_int8_t..u_int64_t, which musl (OpenWrt) and glibc hide
# under -std=c11 unless _DEFAULT_SOURCE is set. FreeBSD always has them.
NDPI_FLAGS := -D_DEFAULT_SOURCE -DHAVE_NDPI -DHAVE_PCAP -DKARAMAZOV_NDPI_LICENSE_ARG=$(NDPI_LICENSE_ARG) -DKARAMAZOV_NDPI_FLOW_SPLIT=$(NDPI_FLOW_SPLIT) -DKARAMAZOV_NDPI_INPUT_INFO=$(NDPI_INPUT_INFO) -DKARAMAZOV_NDPI_ALLOC=$(NDPI_ALLOC) $(NDPI_INC)
ALL_CFLAGS += $(NDPI_FLAGS)
LDLIBS += -lndpi -lpcap
endif

CORE_SRCS := flow_table.c packet_parse.c dpi_engine.c policy.c rst_inject.c
# rust-parser.a, made by deploy/build_rust_parser.sh, is the packet parser without unsafe code. It replaces packet_parse.c.
RUST_PARSER ?= $(wildcard rust-parser.a)
ifneq ($(RUST_PARSER),)
CORE_SRCS := $(filter-out packet_parse.c,$(CORE_SRCS))
LDLIBS += $(RUST_PARSER)
ALL_CFLAGS += -DKARAMAZOV_QUIC
endif
DAEMON_SRCS := $(CORE_SRCS) rst_helper.c sandbox_linux.c capture.c main.c
DAEMON_OBJS := $(DAEMON_SRCS:.c=.o)

TARGET := karamazov-dpid
BUILD_DIR := build
TEST_BIN := $(BUILD_DIR)/test_policy
TEST_SRC := ../../tests/test_policy.c

.PHONY: all test test-ndpi print-ndpi-flags clean

all: $(TARGET)

%.o: %.c
	$(CC) $(ALL_CFLAGS) -c $< -o $@

$(TARGET): $(DAEMON_OBJS)
	$(CC) $(ALL_CFLAGS) $(DAEMON_OBJS) $(LDFLAGS) $(LDLIBS) -o $@

test:
	@mkdir -p $(BUILD_DIR)
	$(CC) $(WARN_CFLAGS) $(if $(RUST_PARSER),-DKARAMAZOV_QUIC) -O2 -fsanitize=address,undefined -fno-omit-frame-pointer \
		-I. $(if $(filter 1,$(HAVE_NDPI)),-DHAVE_NDPI $(NDPI_INC),) \
		$(TEST_SRC) $(CORE_SRCS) $(RUST_PARSER) \
		$(if $(filter 1,$(HAVE_NDPI)),-lndpi -lpcap,) -lm -o $(TEST_BIN)
	./$(TEST_BIN)

# Needs libndpi: the other tests use the small engine without it and cannot see whether nDPI recognises anything.
test-ndpi:
	@mkdir -p $(BUILD_DIR)
	$(CC) $(filter-out -O3,$(ALL_CFLAGS)) -O1 -g -fsanitize=address,undefined ../../tests/test_ndpi.c $(CORE_SRCS) $(LDLIBS) -o $(BUILD_DIR)/test_ndpi
	./$(BUILD_DIR)/test_ndpi

print-ndpi-flags:
	@echo "$(NDPI_FLAGS)"

clean:
	rm -rf $(DAEMON_OBJS) $(TARGET) $(BUILD_DIR)
