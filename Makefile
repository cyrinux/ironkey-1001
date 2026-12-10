NAME     = ironkey1001
CC      ?= cc
CFLAGS  ?= -O2
CFLAGS  += -Wall -Wextra -Wno-deprecated-declarations -Isrc
LDLIBS  += -lssl -lcrypto
PREFIX  ?= /usr/local

SRC      = $(wildcard src/*.c)
OBJ      = $(SRC:.c=.o)

all: $(NAME)

$(NAME): $(OBJ)
	$(CC) $(CFLAGS) $(LDFLAGS) $(OBJ) -o $@ $(LDLIBS)

check: $(NAME)
	./$(NAME) --selftest

install: $(NAME)
	install -Dm755 $(NAME) $(DESTDIR)$(PREFIX)/bin/$(NAME)

clean:
	rm -f $(OBJ) $(NAME)

.PHONY: all check install clean
