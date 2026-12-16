# rdb - x86-64 Linux ptrace debugger (C11/GNU C)
#
#   make              release build  -> build/rdb
#   make BUILD=debug  debug build (-g -O0, AddressSanitizer off) -> build/rdb
#   make run ARGS=./prog   build and start the debugger on ./prog
#   make clean        remove build artifacts

CC       ?= gcc
BUILD    ?= release
TARGET   := build/rdb
SRC_DIR  := src
INC_DIR  := include
OBJ_DIR  := build/obj

CFLAGS := -std=gnu11 -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -I$(INC_DIR) -MMD -MP
ifeq ($(BUILD),debug)
  CFLAGS += -g -O0
else
  CFLAGS += -O2
endif

SRCS := $(wildcard $(SRC_DIR)/*.c)
OBJS := $(patsubst $(SRC_DIR)/%.c,$(OBJ_DIR)/%.o,$(SRCS))
DEPS := $(OBJS:.o=.d)

.PHONY: all run clean
all: $(TARGET)

$(TARGET): $(OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

$(OBJ_DIR)/%.o: $(SRC_DIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

run: $(TARGET)
	./$(TARGET) $(ARGS)

clean:
	rm -rf build

-include $(DEPS)
