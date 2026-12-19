CC ?= cc

# Optional x86-64-v3 tuning:
#   make ARCH_TUNE="-march=x86-64-v3"
ARCH_TUNE ?=

WARN_CFLAGS := -std=c11 -Wall -Wextra -Werror
HARDEN_CFLAGS := -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
OPT_CFLAGS := -O3 $(ARCH_TUNE)
CFLAGS ?= $(OPT_CFLAGS)

ALL_CFLAGS := $(WARN_CFLAGS) $(HARDEN_CFLAGS) $(CFLAGS) -I.
LDLIBS := -lm

CORE_SRCS := karamazov_ml.c
CORE_OBJS := $(CORE_SRCS:.c=.o)

BUILD_DIR := build
TEST_BIN := $(BUILD_DIR)/test_ml
TEST_SRC := ../../tests/test_ml.c

.PHONY: all test clean

all: $(CORE_OBJS)

%.o: %.c karamazov_ml.h
	$(CC) $(ALL_CFLAGS) -c $< -o $@

test:
	@mkdir -p $(BUILD_DIR)
	$(CC) $(WARN_CFLAGS) -O2 -fsanitize=address,undefined -fno-omit-frame-pointer \
		-I. $(TEST_SRC) $(CORE_SRCS) $(LDLIBS) -o $(TEST_BIN)
	./$(TEST_BIN)

clean:
	rm -rf $(CORE_OBJS) $(BUILD_DIR)
