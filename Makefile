CC ?= cc

BUILD_DIR := build
TARGET := $(BUILD_DIR)/monero_seed_words
SRC := monero_seed_words.c
HDR := english.h

CFLAGS := -std=c99 -O3 -march=native -flto -DNDEBUG -Wall -Wextra -Wpedantic
LDFLAGS := -flto

.PHONY: all clean

all: $(TARGET)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(TARGET): $(SRC) $(HDR) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET) $(LDFLAGS)

clean:
	rm -rf $(BUILD_DIR)