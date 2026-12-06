FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    WINEDEBUG=-all \
    PYTHONUNBUFFERED=1

RUN sed -i 's/^Components: main$/Components: main contrib non-free non-free-firmware/' \
      /etc/apt/sources.list.d/debian.sources \
    && dpkg --add-architecture i386 \
    && apt-get update \
    && apt-get install -y --no-install-recommends python3 wine wine64 ca-certificates iptables gosu binutils util-linux \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/neutron
COPY neutron.py analyze.py binary_inspect.py profile_builder.py probe_http.py ai_engine.py ./
COPY container-entrypoint.sh /usr/local/bin/neutron-entrypoint
RUN chmod 0755 /usr/local/bin/neutron-entrypoint
ENTRYPOINT ["/usr/local/bin/neutron-entrypoint"]
