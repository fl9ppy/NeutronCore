#!/bin/sh
set -eu

backend_port=${NEUTRON_BACKEND_PORT:-18080}
host_uid=${NEUTRON_HOST_UID:-1000}
host_gid=${NEUTRON_HOST_GID:-1000}
runtime_home="/tmp/neutron-home-$host_uid"
app_root=/work
service_home=/tmp/neutron-service-home
service_tmp=/tmp/neutron-service-tmp

case "$backend_port" in
  ''|*[!0-9]*) echo "invalid backend port" >&2; exit 2 ;;
esac

# Allow in-container loopback traffic (the proxy-to-backend hop), then reject
# connections to the backend port arriving on the container network interface.
iptables -I INPUT 1 -i lo -j ACCEPT
iptables -I INPUT 2 -p tcp --dport "$backend_port" -j DROP

mkdir -p "$runtime_home"
chown "$host_uid:$host_gid" "$runtime_home"
# Execute an isolated working copy. A tested executable must not be able to
# alter its host-mounted source tree, including while probes send test input.
mkdir -p "$app_root"
cp -a /input/. "$app_root/"
chmod -R a+rX "$app_root"
chown -R 65534:65534 "$app_root"
chmod 1777 "$app_root"
mkdir -p "$service_home" "$service_tmp"
chown -R 65534:65534 "$service_home" "$service_tmp"
export HOME="$runtime_home"
export WINEPREFIX="$runtime_home/.wine"
exec python3 /opt/neutron/neutron.py "$@"
