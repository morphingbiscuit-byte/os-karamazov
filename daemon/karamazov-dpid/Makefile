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
# nDPI's headers use the BSD types u_int8_t..u_int64_t, which musl (OpenWrt) and glibc hide
# under -std=c11 unless _DEFAULT_SOURCE is set. FreeBSD always has them.
ALL_CFLAGS += -D_DEFAULT_SOURCE -DHAVE_NDPI -DHAVE_PCAP -DKARAMAZOV_NDPI_LICENSE_ARG=$(NDPI_LICENSE_ARG) -DKARAMAZOV_NDPI_FLOW_SPLIT=$(NDPI_FLOW_SPLIT) $(NDPI_INC)
LDLIBS += -lndpi -lpcap
endif

CORE_SRCS := flow_table.c packet_parse.c dpi_engine.c policy.c rst_inject.c
# RUST_PARSER=/path/to/libkaramazov_packet_rs.a links the packet parser without unsafe code instead of packet_parse.c.
# Build it with: cargo build --release -p karamazov-packet-ffi
ifneq ($(RUST_PARSER),)
CORE_SRCS := $(filter-out packet_parse.c,$(CORE_SRCS))
LDLIBS += $(RUST_PARSER)
endif
DAEMON_SRCS := $(CORE_SRCS) sandbox_linux.c main.c
DAEMON_OBJS := $(DAEMON_SRCS:.c=.o)

TARGET := karamazov-dpid
BUILD_DIR := build
TEST_BIN := $(BUILD_DIR)/test_policy
TEST_SRC := ../../tests/test_policy.c

.PHONY: all test clean

all: $(TARGET)

%.o: %.c
	$(CC) $(ALL_CFLAGS) -c $< -o $@

$(TARGET): $(DAEMON_OBJS)
	$(CC) $(ALL_CFLAGS) $(DAEMON_OBJS) $(LDFLAGS) $(LDLIBS) -o $@

test:
	@mkdir -p $(BUILD_DIR)
	$(CC) $(WARN_CFLAGS) -O2 -fsanitize=address,undefined -fno-omit-frame-pointer \
		-I. $(if $(filter 1,$(HAVE_NDPI)),-DHAVE_NDPI $(NDPI_INC),) \
		$(TEST_SRC) $(CORE_SRCS) \
		$(if $(filter 1,$(HAVE_NDPI)),-lndpi -lpcap,) -lm -o $(TEST_BIN)
	./$(TEST_BIN)

clean:
	rm -rf $(DAEMON_OBJS) $(TARGET) $(BUILD_DIR)
