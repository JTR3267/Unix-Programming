CC = gcc
CFLAGS = -shared -fPIC
LDFLAGS_CAPSTONE = -lcapstone

all: libzpoline.so.1 libzpoline.so.2 libzpoline.so logger.so

libzpoline.so.1: libzpoline1.c
	$(CC) $(CFLAGS) -o $@ $<

libzpoline.so.2: libzpoline2.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS_CAPSTONE)

libzpoline.so: libzpoline3.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS_CAPSTONE)

logger.so: hook.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f libzpoline.so.1 libzpoline.so.2 libzpoline.so logger.so