CC      ?= gcc

# Deteksi flag MySQL/MariaDB: mysql_config -> mariadb_config -> pkg-config -> default Debian/Ubuntu
MYSQL_CFLAGS := $(shell mysql_config --cflags 2>/dev/null || mariadb_config --cflags 2>/dev/null || pkg-config --cflags mysqlclient 2>/dev/null || pkg-config --cflags libmariadb 2>/dev/null || echo -I/usr/include/mysql)
MYSQL_LIBS   := $(shell mysql_config --libs 2>/dev/null || mariadb_config --libs 2>/dev/null || pkg-config --libs mysqlclient 2>/dev/null || pkg-config --libs libmariadb 2>/dev/null || echo -lmysqlclient)

# Opsi opsional: set USE_ZLIB_STUB=1 jika tetap ingin mengompilasi zlib_stub.c
USE_ZLIB_STUB ?= 0

CFLAGS  ?= -O2 -Wall -Wextra -Wno-format-truncation
CFLAGS  += -pthread -D_GNU_SOURCE -DAGAM_ENABLE_SSL -DAGAM_ENABLE_MYSQL $(MYSQL_CFLAGS)
LDFLAGS += -pthread
LDLIBS  += -lsqlite3 -lssl -lcrypto -lcurl $(MYSQL_LIBS) -ldl -lm

SRCS = main.c \
       agam_core.c \
       agam_compiler.c \
       agam_crypto_sess.c \
       agam_db.c \
       agam_http_net.c \
       agam_ai_analitik.c \
       agam_smtp.c \
       agam_ws.c \
       agam_vm.c \
       agam_async_task.c \
       agam_iot_transpile.c \
       agam_mcp.c \
       agam_exec.c

ifeq ($(USE_ZLIB_STUB),1)
	SRCS += zlib_stub.c
	CFLAGS += -DAGAM_TANPA_ZLIB
else
	LDLIBS += -lz
endif

OBJS   = $(SRCS:.c=.o)
TARGET = agamtama

LITE_SRCS = main.c \
            agam_core.c \
            agam_compiler.c \
            agam_crypto_sess.c \
            agam_db.c \
            agam_http_net.c \
            agam_ai_analitik.c \
            agam_smtp.c \
            agam_ws.c \
            agam_vm.c \
            agam_async_task.c \
            agam_iot_transpile.c \
       agam_mcp.c \
       agam_exec.c
LITE_OBJS   = $(LITE_SRCS:.c=.lite.o)
LITE_TARGET = agamtama-lite

.PHONY: all lite clean rebuild check-libs

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(LDFLAGS) $(OBJS) -o $@ $(LDLIBS)

%.o: %.c $(wildcard *.h)
	$(CC) $(CFLAGS) -c $< -o $@

lite: CFLAGS += -DAGAM_IOT_LITE_BUILD
lite: $(LITE_TARGET)

$(LITE_TARGET): $(LITE_OBJS)
	$(CC) -pthread $(LITE_OBJS) -o $@ -lsqlite3 -lssl -lcrypto -lcurl -lz -ldl -lm

%.lite.o: %.c $(wildcard *.h)
	$(CC) -O2 -Wall -Wextra -Wno-format-truncation -pthread -D_GNU_SOURCE -DAGAM_IOT_LITE_BUILD -c $< -o $@

rebuild: clean all

check-libs:
	@echo "MYSQL_CFLAGS = $(MYSQL_CFLAGS)"
	@echo "MYSQL_LIBS   = $(MYSQL_LIBS)"

clean:
	rm -f $(OBJS) $(LITE_OBJS) $(TARGET) $(LITE_TARGET)
test: agamtama
	sh tests/jalankan.sh
