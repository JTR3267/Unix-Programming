CC = gcc
CFLAGS = -Wall -Wextra -g
LDFLAGS_CAPSTONE = -lcapstone

all: sdb

sdb: sdb.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS_CAPSTONE)

clean:
	rm -f sdb