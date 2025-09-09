# Makefile for Gotoku

# Compiler and flags
CC = gcc
# CFLAGS: Warnings, Optimization (optional), Standard (optional)
CFLAGS = -Wall -Wextra -g  # -O2 for optimization, -std=c99 if needed

# --- Target Names ---
TARGET_LIB = libgotoku.so
TARGET_EXE = gotoku.local

# --- Source Files ---
LIB_SRC = libgotoku_dummy.c
EXE_SRC = gotoku.c

# --- Default Goal ---
# The first target is the default when you just run 'make'
all: clean $(TARGET_EXE)

# --- Rule to create the Shared Library ---
$(TARGET_LIB): $(LIB_SRC)
	@echo "Linking shared library $@"
	$(CC) $(CFLAGS) -shared -fPIC -o $@ $<

# --- Rule to create the Executable ---
$(TARGET_EXE): $(EXE_SRC) $(TARGET_LIB)
	@echo "Linking executable $@"
	# -L. tells the linker to look for libraries in the current directory
	# -lgotoku tells the linker to link against libgotoku.so (linker adds lib prefix and .so suffix)
	# -Wl,-rpath,'$$ORIGIN' tells the executable to look for shared libraries in its own directory at runtime
	$(CC) $(CFLAGS) -o $@ $(EXE_SRC) -L. -lgotoku -Wl,-rpath=. -ldl

# --- Clean Rule ---
# Removes generated files
clean:
	@echo "Cleaning up generated files..."
	rm -f $(TARGET_LIB) $(TARGET_EXE) .o core.

# --- Phony Targets ---
# Targets that don't represent actual files
.PHONY: all clean