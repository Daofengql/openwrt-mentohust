CC ?= gcc
STRIP ?= strip
CFLAGS ?= -std=gnu11 -Wall -O2 -DNO_NOTIFY -static-libgcc
LDFLAGS ?= -ldl
OUT ?= mentohust

SRCS := \
	src/mentohust.c \
	src/dlfunc.c \
	src/md5.c \
	src/mycheck.c \
	src/myconfig.c \
	src/myfunc.c \
	src/mylog.c \
	src/strnormalize.c \
	src/myini.c \
	src/mystate.c \
	src/runtime_cfg.c \
	src/net_ops.c \
	src/probe.c \
	src/mtu_probe.c \
	src/qos_monitor.c \
	src/link_health.c \
	src/account_pool.c \
	src/policy.c \
	src/telemetry.c

.PHONY: all clean

all: $(OUT)

$(OUT): $(SRCS)
	$(CC) $(CFLAGS) $(SRCS) -o $(OUT) $(LDFLAGS)
	$(STRIP) $(OUT)

clean:
	rm -f $(OUT)
