CC := $(shell command -v x86_64-w64-mingw32-gcc 2>/dev/null || command -v i686-w64-mingw32-gcc 2>/dev/null)

.PHONY: all clean
all: vulnerable_http.exe vulnerable_lfi.exe vulnerable_lfi_linux

vulnerable_http.exe: vulnerable_http.c
	@test -n "$(CC)" || (echo "Install mingw-w64 to build the Windows demo executable" >&2; exit 1)
	$(CC) -O2 -Wall -Wextra $< -o $@ -lws2_32

vulnerable_lfi.exe: vulnerable_lfi.c
	@test -n "$(CC)" || (echo "Install mingw-w64 to build the Windows demo executable" >&2; exit 1)
	$(CC) -O2 -Wall -Wextra $< -o $@ -lws2_32

vulnerable_lfi_linux: vulnerable_lfi_linux.c
	$(shell command -v gcc 2>/dev/null || command -v cc 2>/dev/null) -static -O2 -Wall -Wextra $< -o $@

clean:
	rm -f vulnerable_http.exe vulnerable_lfi.exe vulnerable_lfi_linux
