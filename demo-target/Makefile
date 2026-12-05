# Build actual PE/Win32 executables. winegcc creates a Linux launcher and .exe.so,
# which is not the Win32 artifact this demo needs.
TARGETS = legacy_med_server.exe legacy_plc_server.exe legacy_inventory_server.exe

MINGW64 := $(shell command -v x86_64-w64-mingw32-gcc 2>/dev/null)
MINGW32 := $(shell command -v i686-w64-mingw32-gcc 2>/dev/null)

.PHONY: all clean check-toolchain
all: check-toolchain $(TARGETS)

check-toolchain:
	@if [ -z "$(MINGW64)$(MINGW32)" ]; then \
		echo "MinGW cross-compiler not found. Install mingw-w64 and use i686-w64-mingw32-gcc or x86_64-w64-mingw32-gcc" >&2; \
		exit 1; \
	fi

%.exe: %.c | check-toolchain
ifneq ($(MINGW64),)
	$(MINGW64) -O2 $< -o $@ -lws2_32
else ifneq ($(MINGW32),)
	$(MINGW32) -O2 $< -o $@ -lws2_32
else
	$(error MinGW cross-compiler not found. Install mingw-w64 and use i686-w64-mingw32-gcc or x86_64-w64-mingw32-gcc)
endif

clean:
	rm -f $(TARGETS) *.exe.so *.o
