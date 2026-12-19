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
ALL_CFLAGS += -DHAVE_NDPI -DHAVE_PCAP $(NDPI_INC)
LDLIBS += -lndpi -lpcap
endif

CORE_SRCS := flow_table.c packet_parse.c dpi_engine.c policy.c rst_inject.c
DAEMON_SRCS := $(CORE_SRCS) main.c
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
