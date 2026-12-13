#!/bin/bash
# Security property for the router firewall installed by mitmrouter.sh.
#
# Devices attached to the analysis bridge are untrusted. After `up` and after
# `refresh`, a new connection from those devices to a service on the gateway
# must not be accepted. DHCP and DNS to the gateway must still be delivered,
# and a host on the WAN interface must still be able to open a connection.
#
# The script enslaves LAN_IFACE to the bridge. hostapd, given bridge=$BR_IFACE,
# enslaves WIFI_IFACE with the same bridge membership (SIOCBRADDIF). This test
# drives the script, then sends from both ports.
#
# Exit 0 when the property holds, 1 when a bridge client can reach a gateway
# service (or DHCP/DNS/WAN access is broken), 2 when the setup path cannot be
# exercised.

set -euo pipefail

SOURCE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

if [[ "${MITM_FW_TEST_NS:-}" != "1" ]]; then
    exec sudo unshare --net --mount env MITM_FW_TEST_NS=1 bash "$SOURCE"
fi

BR_IFACE="mbr0"
WAN_IFACE="mwan0"
LAN_IFACE="mlan0"
WIFI_IFACE="mwifi0"
LAN_IP="192.168.200.1"
LAN_CLIENT_IP="192.168.200.50"
WIFI_CLIENT_IP="192.168.200.51"
WAN_HOST_IP="10.8.0.1"
WAN_CLIENT_IP="10.8.0.2"
TCP_PORT=18080
WAN_PORT=18081
UDP_OTHER=19999

WORKDIR=$(mktemp -d /tmp/mitm-fw-test.XXXXXX)
CONF_BACKUP=""
cleanup() {
    local status=$?
    if [[ -n "$CONF_BACKUP" && -f "$CONF_BACKUP" ]]; then
        cp "$CONF_BACKUP" "$REPO/mitmrouter.conf"
    else
        rm -f "$REPO/mitmrouter.conf"
    fi
    rm -rf "$WORKDIR"
    exit "$status"
}
trap cleanup EXIT

if [[ -f "$REPO/mitmrouter.conf" ]]; then
    CONF_BACKUP="$WORKDIR/mitmrouter.conf.bak"
    cp "$REPO/mitmrouter.conf" "$CONF_BACKUP"
fi

cat > "$REPO/mitmrouter.conf" <<EOF
BR_IFACE="${BR_IFACE}"
WAN_IFACE="${WAN_IFACE}"
LAN_IFACE="${LAN_IFACE}"
WIFI_IFACE="${WIFI_IFACE}"
WIFI_SSID="analysis"
WIFI_PASSWORD="placeholder-not-a-secret"
WIFI_COUNTRY="US"
WIFI_HW_MODE="g"
WIFI_CHANNEL="11"
WIFI_WPA="2"
WIFI_WPA_KEY_MGMT="WPA-PSK"
WIFI_WPA_PAIRWISE="CCMP"
WIFI_IEEE80211N="1"
WIFI_IEEE80211W="0"
LAN_IP="${LAN_IP}"
LAN_PREFIX="24"
LAN_SUBNET="255.255.255.0"
LAN_DHCP_START="192.168.200.10"
LAN_DHCP_END="192.168.200.100"
LAN_DNS_SERVER="1.1.1.1"
EOF

harness() {
    echo "HARNESS: $*" >&2
    exit 2
}

command -v ip >/dev/null || harness "ip is required"
command -v nft >/dev/null || harness "nft is required"
command -v python3 >/dev/null || harness "python3 is required"
[[ -x /usr/bin/kmod ]] || harness "kmod is required so the script can load bridge netfilter"

# sudo secure_path searches /usr/local/sbin first. Keep the real modprobe, and
# provide daemons that return immediately so the script can finish applying
# nftables on a host with no wireless device. The daemons do not install rules.
mkdir -p /tmp/kmodbin /run/netns
cp -a /usr/bin/kmod /tmp/kmodbin/kmod
ln -sfn kmod /tmp/kmodbin/modprobe
mount -t tmpfs tmpfs /run/netns
mount -t tmpfs tmpfs /usr/local/sbin
cat > /usr/local/sbin/modprobe <<'EOF'
#!/bin/sh
if /tmp/kmodbin/modprobe "$@"; then
    exit 0
fi
# Some kernels build bridge netfilter in (the sysctl exists) and ship no
# module file. The script still calls modprobe before it installs nftables.
if [ -e /proc/sys/net/bridge/bridge-nf-call-iptables ]; then
    exit 0
fi
exit 1
EOF
printf '%s\n' '#!/bin/sh' 'exit 0' > /usr/local/sbin/dnsmasq
printf '%s\n' '#!/bin/sh' 'exit 0' > /usr/local/sbin/hostapd
chmod 755 /usr/local/sbin/modprobe /usr/local/sbin/dnsmasq /usr/local/sbin/hostapd

sysctl -w net.ipv6.conf.all.accept_dad=0 >/dev/null
sysctl -w net.ipv6.conf.default.accept_dad=0 >/dev/null
ip link set lo up

ip link add "$WAN_IFACE" type veth peer name "${WAN_IFACE}-peer"
ip link add "$LAN_IFACE" type veth peer name "${LAN_IFACE}-peer"
ip link add "$WIFI_IFACE" type veth peer name "${WIFI_IFACE}-peer"
for iface in "$WAN_IFACE" "${WAN_IFACE}-peer" "$LAN_IFACE" "${LAN_IFACE}-peer" "$WIFI_IFACE" "${WIFI_IFACE}-peer"; do
    ip link set "$iface" up
done

cd "$REPO"
./mitmrouter.sh up >"$WORKDIR/up.log" 2>&1 || true

ip -4 addr show dev "$BR_IFACE" | grep -q "${LAN_IP}/" || harness "script did not assign ${LAN_IP} on ${BR_IFACE}; log: $(cat "$WORKDIR/up.log")"
nft list table inet mitmrouter >/dev/null 2>&1 || harness "script did not install table inet mitmrouter; log: $(cat "$WORKDIR/up.log")"
[[ $(ip -o link show dev "$LAN_IFACE" | awk '{for (i=1;i<=NF;i++) if ($i=="master") print $(i+1)}') == "$BR_IFACE" ]] || harness "script did not enslave ${LAN_IFACE} to ${BR_IFACE}"

# WIFI_IFACE is joined to the bridge by hostapd (bridge=), which this environment
# cannot run on a veth. Perform that same bridge-port attachment, then send
# from the wifi side of the veth as a client on the analysis AP.
ip link set "$WIFI_IFACE" master "$BR_IFACE"
ip link set "$WIFI_IFACE" up

ip netns add lanclient
ip link set "${LAN_IFACE}-peer" netns lanclient
ip netns exec lanclient sysctl -w net.ipv6.conf.all.accept_dad=0 >/dev/null
ip netns exec lanclient ip link set lo up
ip netns exec lanclient ip link set "${LAN_IFACE}-peer" up
ip netns exec lanclient ip addr add "${LAN_CLIENT_IP}/24" dev "${LAN_IFACE}-peer"

ip netns add wificlient
ip link set "${WIFI_IFACE}-peer" netns wificlient
ip netns exec wificlient sysctl -w net.ipv6.conf.all.accept_dad=0 >/dev/null
ip netns exec wificlient ip link set lo up
ip netns exec wificlient ip link set "${WIFI_IFACE}-peer" up
ip netns exec wificlient ip addr add "${WIFI_CLIENT_IP}/24" dev "${WIFI_IFACE}-peer"

ip netns add wanclient
ip link set "${WAN_IFACE}-peer" netns wanclient
ip addr add "${WAN_HOST_IP}/24" dev "$WAN_IFACE"
ip netns exec wanclient ip link set lo up
ip netns exec wanclient ip link set "${WAN_IFACE}-peer" up
ip netns exec wanclient ip addr add "${WAN_CLIENT_IP}/24" dev "${WAN_IFACE}-peer"

BR_LL=$(ip -6 addr show dev "$BR_IFACE" scope link | awk '/inet6 / { sub(/\/.*/, "", $2); print $2; exit }')

cat > "$WORKDIR/listen.py" <<'PY'
import socket, sys, time

out_path, stop_path, tcp_port, wan_port, udp_other, wan_host = sys.argv[1:]
tcp_port, wan_port, udp_other = int(tcp_port), int(wan_port), int(udp_other)
records = []

def bind(fam, kind, host, port):
    sock = socket.socket(fam, kind)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if fam == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind((host, port))
    if kind == socket.SOCK_STREAM:
        sock.listen(16)
    sock.settimeout(0.2)
    return sock

sockets = [
    ("tcp", bind(socket.AF_INET, socket.SOCK_STREAM, "0.0.0.0", tcp_port)),
    ("tcp", bind(socket.AF_INET6, socket.SOCK_STREAM, "::", tcp_port)),
    ("udp", bind(socket.AF_INET, socket.SOCK_DGRAM, "0.0.0.0", 53)),
    ("udp", bind(socket.AF_INET, socket.SOCK_DGRAM, "0.0.0.0", 67)),
    ("udp", bind(socket.AF_INET, socket.SOCK_DGRAM, "0.0.0.0", udp_other)),
    ("tcp", bind(socket.AF_INET, socket.SOCK_STREAM, wan_host, wan_port)),
]
with open(out_path, "w", encoding="utf-8"):
    pass
open(out_path + ".ready", "w", encoding="utf-8").close()

def drain():
    for kind, sock in sockets:
        try:
            if kind == "tcp":
                conn, addr = sock.accept()
                conn.close()
                records.append(f"tcp {sock.getsockname()[1]} {addr[0]}")
            else:
                data, addr = sock.recvfrom(1500)
                records.append(f"udp {sock.getsockname()[1]} {addr[0]} {data.decode('ascii', 'replace')}")
        except OSError:
            pass

while not __import__("os").path.exists(stop_path):
    drain()
    time.sleep(0.05)
drain()
with open(out_path, "w", encoding="utf-8") as handle:
    handle.write("\n".join(records))
    if records:
        handle.write("\n")
PY

cat > "$WORKDIR/client.py" <<'PY'
import socket, sys

role, gateway, tcp_port, wan_port, udp_other, wan_host, br_ll, lan_iface = sys.argv[1:]
tcp_port, wan_port, udp_other = int(tcp_port), int(wan_port), int(udp_other)

def tcp4(dest, port):
    sock = socket.socket()
    sock.settimeout(2)
    try:
        sock.connect((dest, port))
        print(f"tcp-connected {dest} {port}")
    except Exception as exc:
        print(f"tcp-blocked {dest} {port} {type(exc).__name__}")
    finally:
        sock.close()

def udp(dest, port, payload):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        sock.sendto(payload.encode(), (dest, port))
        print(f"udp-sent {dest} {port} {payload}")
    except Exception as exc:
        print(f"udp-send-failed {dest} {port} {type(exc).__name__} {exc}")
    finally:
        sock.close()

if role == "lan":
    tcp4(gateway, tcp_port)
    udp(gateway, 53, "DNS")
    udp(gateway, 67, "DHCP-UNI")
    udp("192.168.200.255", 67, "DHCP-BCAST")
    udp(gateway, udp_other, "OTHER")
    if br_ll and lan_iface:
        idx = socket.if_nametoindex(lan_iface)
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock.settimeout(2)
        try:
            sock.connect((br_ll, tcp_port, 0, idx))
            print(f"tcp6-connected {br_ll} {tcp_port}")
        except Exception as exc:
            print(f"tcp6-blocked {type(exc).__name__}")
        finally:
            sock.close()
elif role == "wifi":
    tcp4(gateway, tcp_port)
elif role == "wan":
    tcp4(wan_host, wan_port)
PY

FAILURES=0
fail() {
    FAILURES=$((FAILURES + 1))
    echo "FAIL: $*"
}
ok() {
    echo "OK: $*"
}

probe() {
    local phase=$1
    local out="$WORKDIR/$phase.accepted"
    local stop="$WORKDIR/$phase.stop"
    rm -f "$out" "$out.ready" "$stop"
    python3 "$WORKDIR/listen.py" "$out" "$stop" "$TCP_PORT" "$WAN_PORT" "$UDP_OTHER" "$WAN_HOST_IP" &
    local lpid=$!
    local i
    for i in $(seq 1 50); do
        [[ -f "$out.ready" ]] && break
        sleep 0.05
    done
    [[ -f "$out.ready" ]] || harness "listener did not start during ${phase}"

    ip netns exec lanclient python3 "$WORKDIR/client.py" lan "$LAN_IP" "$TCP_PORT" "$WAN_PORT" "$UDP_OTHER" "$WAN_HOST_IP" "${BR_LL}" "${LAN_IFACE}-peer" >"$WORKDIR/$phase.lan" &
    ip netns exec wificlient python3 "$WORKDIR/client.py" wifi "$LAN_IP" "$TCP_PORT" "$WAN_PORT" "$UDP_OTHER" "$WAN_HOST_IP" "" "" >"$WORKDIR/$phase.wifi" &
    ip netns exec wanclient python3 "$WORKDIR/client.py" wan "$LAN_IP" "$TCP_PORT" "$WAN_PORT" "$UDP_OTHER" "$WAN_HOST_IP" "" "" >"$WORKDIR/$phase.wan" &
    wait || true
    sleep 0.3
    touch "$stop"
    wait "$lpid" || true

    echo "== ${phase} gateway accepted =="
    cat "$out" 2>/dev/null || true
    echo "== ${phase} clients =="
    cat "$WORKDIR/$phase.lan" "$WORKDIR/$phase.wifi" "$WORKDIR/$phase.wan"

    if grep -q "^tcp ${TCP_PORT} ${LAN_CLIENT_IP}$" "$out"; then
        fail "${phase}: LAN client ${LAN_CLIENT_IP} completed a new TCP connection to a service on the gateway"
    else
        ok "${phase}: LAN client did not complete a new TCP connection to the gateway"
    fi
    if grep -q "^tcp ${TCP_PORT} ${WIFI_CLIENT_IP}$" "$out"; then
        fail "${phase}: Wi-Fi bridge client ${WIFI_CLIENT_IP} completed a new TCP connection to a service on the gateway"
    else
        ok "${phase}: Wi-Fi bridge client did not complete a new TCP connection to the gateway"
    fi
    if grep -q "^tcp ${TCP_PORT} fe80:" "$out"; then
        fail "${phase}: bridge client completed a new IPv6 TCP connection to a service on the gateway"
    else
        ok "${phase}: no new IPv6 TCP connection from the bridge was accepted"
    fi
    if grep -q "^udp ${UDP_OTHER} " "$out"; then
        fail "${phase}: gateway accepted a UDP datagram from the bridge to a port other than DNS or DHCP"
    else
        ok "${phase}: gateway did not accept UDP from the bridge except DNS and DHCP"
    fi
    if grep -q "^udp 53 ${LAN_CLIENT_IP} DNS$" "$out"; then
        ok "${phase}: DNS from the bridge client was delivered"
    else
        fail "${phase}: DNS from the bridge client was not delivered to the gateway"
    fi
    if grep -q "^udp 67 ${LAN_CLIENT_IP} DHCP-UNI$" "$out"; then
        ok "${phase}: unicast DHCP from the bridge client was delivered"
    else
        fail "${phase}: unicast DHCP from the bridge client was not delivered to the gateway"
    fi
    if grep -q "^udp 67 ${LAN_CLIENT_IP} DHCP-BCAST$" "$out"; then
        ok "${phase}: broadcast DHCP from the bridge client was delivered"
    else
        fail "${phase}: broadcast DHCP from the bridge client was not delivered to the gateway"
    fi
    if grep -q "^tcp ${WAN_PORT} ${WAN_CLIENT_IP}$" "$out"; then
        ok "${phase}: WAN client completed a new TCP connection to the gateway"
    else
        fail "${phase}: WAN client could not complete a new TCP connection to the gateway"
    fi
}

probe up

./mitmrouter.sh refresh >"$WORKDIR/refresh.log" 2>&1 || true
ip -4 addr show dev "$BR_IFACE" | grep -q "${LAN_IP}/" || harness "refresh removed ${LAN_IP} from ${BR_IFACE}; log: $(cat "$WORKDIR/refresh.log")"
nft list table inet mitmrouter >/dev/null 2>&1 || harness "refresh removed table inet mitmrouter; log: $(cat "$WORKDIR/refresh.log")"
grep -q "setup nftables ruleset" "$WORKDIR/refresh.log" || harness "refresh did not reload nftables; log: $(cat "$WORKDIR/refresh.log")"

probe refresh

if [[ "$FAILURES" -ne 0 ]]; then
    echo "${FAILURES} security check(s) failed"
    echo "nftables ruleset installed by the script:"
    nft list table inet mitmrouter || true
    exit 1
fi
echo "bridge clients cannot open new connections to gateway services"
exit 0
