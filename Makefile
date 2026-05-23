CC = gcc
CFLAGS = -Wall -Wextra -O2 -D_GNU_SOURCE
LDFLAGS = -lcrypto -lpthread

SRCS = src/main.c src/storage.c src/crypto.c src/socket_server.c
OBJS = $(SRCS:.c=.o)
TARGET = bw_vaultd

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET)
