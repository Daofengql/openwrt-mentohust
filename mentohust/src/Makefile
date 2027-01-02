include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/package.mk

CC ?= mips-openwrt-linux-gcc
CFLAGS ?= -Wall -g -O2 -DNO_NOTIFY
INC_DIR= $(STAGING_DIR)/usr/include -I$(BUILD_DIR)/libpcap-*/ipkg-install/usr/include
LINK_DIR= $(STAGING_DIR)/usr/lib -L$(BUILD_DIR)/libpcap-*/ipkg-install/usr/lib
LIBS ?= -ldl -lpcap

OBJ  = mentohust.o dlfunc.o md5.o mycheck.o myconfig.o myfunc.o mylog.o strnormalize.o myini.o mystate.o runtime_cfg.o net_ops.o probe.o mtu_probe.o qos_monitor.o link_health.o account_pool.o policy.o telemetry.o
.PHONY: all

all: mentohust

mentohust: $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LIBS) -I$(INC_DIR) -L$(LINK_DIR) $(LDFLAGS)

mentohust.o : mentohust.c
	$(CC) $(CFLAGS) -c $< -I$(INC_DIR)

dlfunc.o : dlfunc.c
	$(CC) $(CFLAGS) -c $< -I$(INC_DIR) 

md5.o        : md5.c md5.h
	$(CC) $(CFLAGS) -c $< -I$(INC_DIR)

strnormalize.o: strnormalize.c strnormalize.h
	$(CC) $(CFLAGS) -c $< -I$(INC_DIR)

mycheck.o : mycheck.c
	$(CC) $(CFLAGS) -c $< -I$(INC_DIR)

myconfig.o : myconfig.c
	$(CC) $(CFLAGS) -c $< -I$(INC_DIR)

myfunc.o : myfunc.c
	$(CC) $(CFLAGS) -c $< -I$(INC_DIR)
	
myini.o : myini.c
	$(CC) $(CFLAGS) -c $< -I$(INC_DIR)	
	
mystate.o : mystate.c mystate.h mylog.h
	$(CC) $(CFLAGS) -c $< -I$(INC_DIR)

mylog.o : mylog.c mylog.h
	$(CC) $(CFLAGS) -c $< -I$(INC_DIR)
        
clean :
	rm -v $(OBJ) mentohust
