CC      ?= cc
CFLAGS  += -O2 -pipe -std=gnu17 -fPIC -Wall -Wextra -Werror \
           -Wstrict-prototypes -Wmissing-prototypes -Wpointer-arith \
           -Wno-unused-parameter
PREFIX	?= /usr/local
LDFLAGS += -shared -Wl,-soname,nss_rayfish.so.1

OBJS    = nss_rayfish.o
TARGET  = nss_rayfish.so.1

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $(OBJS)

nss_rayfish.o: nss_rayfish.c
	$(CC) $(CFLAGS) -c -o $@ nss_rayfish.c

clean:
	rm -f $(OBJS) $(TARGET)

install: $(TARGET)
	install -d -o root -g wheel -m 755 $(PREFIX)/lib
	install -o root -g wheel -m 555 $(TARGET) $(PREFIX)/lib/$(TARGET)

.PHONY: all clean install
