FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV WINEPREFIX=/home/neutron/.wine
ENV WINEDEBUG=-all

RUN dpkg --add-architecture i386 && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
      wine wine64 wine32:i386 gcc libc6-dev gcc-mingw-w64-i686 make python3 ca-certificates && \
    rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 10001 -s /usr/sbin/nologin neutron

WORKDIR /app
COPY demo-target/ /app/demo-target/
COPY runtime-shim/ /app/runtime-shim/

RUN make -C /app/demo-target && \
    make -C /app/runtime-shim && \
    chmod +x /app/runtime-shim/neutron-run && \
    chown -R neutron:neutron /app /home/neutron

USER neutron
WORKDIR /app

EXPOSE 9000
CMD ["/app/runtime-shim/neutron-run", "--profile", "med_telemetry", "--bind-all", "/app/demo-target/legacy_med_server.exe"]
