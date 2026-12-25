# Watchtower — pure C11, zero external dependencies.
CC      ?= cc
CFLAGS  ?= -std=c11 -Wall -Wextra -Werror -O2
BIN      = watchtower

all: $(BIN)

$(BIN): watchtower.c
	$(CC) $(CFLAGS) -o $(BIN) watchtower.c

test: $(BIN)
	sh tests/run_tests.sh ./$(BIN)

clean:
	rm -f $(BIN)

.PHONY: all test clean
