CC = gcc
CFLAGS = -O2 -Wall -Wextra -fPIC -D_GNU_SOURCE
LDFLAGS = -shared -ldl

TARGET = libneutron_shim.so

all: $(TARGET)

$(TARGET): shim.c
	$(CC) $(CFLAGS) shim.c -o $(TARGET) $(LDFLAGS)

clean:
	rm -f $(TARGET) *.o
