CC ?= cc
CFLAGS ?= -O2
override CFLAGS += -std=gnu99 -Wall
LDFLAGS ?=

TARGET := githubhosts
OBJS := main.o util.o uci.o net.o hosts.o

all: compile

compile: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $(OBJS)

%.o: %.c githubhosts.h
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) $(TARGET)

install: $(TARGET)
	install -d $(DESTDIR)/usr/sbin
	install -m 755 $(TARGET) $(DESTDIR)/usr/sbin/githubhosts

.PHONY: all compile clean install
