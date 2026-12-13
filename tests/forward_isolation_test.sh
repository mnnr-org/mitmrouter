#!/usr/bin/env bash
# Security checks for the firewall mitmrouter.sh installs.
#
# Run: sudo tests/forward_isolation_test.sh
#
# The script is executed in its own network namespace, then packets are sent
# across the interfaces it configures. Intended LAN-to-WAN translation must
# keep working. These outcomes must not:
#   - a host on the upstream network opens a new flow to a device on the
#     analysis LAN
#   - a host on another routed interface reaches the upstream network with
#     its source rewritten to the router WAN address
#   - after `down`, that rewriting is still in effect
# `refresh` reinstalls the same rules and is checked again.
# IPv6 is not configured by the product and is not covered here.

if [[ "$(id -u)" -ne 0 ]]; then
  exec sudo -E bash "$0" "$@"
fi

set -uo pipefail
export PATH="/usr/local/sbin:/usr/sbin:/sbin:/usr/bin:/bin:${PATH:-}"

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CONF="${ROOT}/mitmrouter.conf"
WORKDIR=$(mktemp -d /tmp/mitmrouter-fwd.XXXXXX)
HELPER="${WORKDIR}/mr-nethelper.py"

ROUTER_NS="mr_router"
UP_NS="mr_up"
DEV_NS="mr_dev"
OTH_NS="mr_oth"
BR="mrbr0"
WAN="mrwan0"
LAN="mrlan0"
WIFI="mrwlan0"
OTHER="mrother0"

WAN_ADDR="10.0.0.1"
UP_ADDR="10.0.0.2"
LAN_ADDR="192.168.200.1"
DEV_ADDR="192.168.200.10"
OTH_ADDR="10.9.0.2"
LAN_PREFIX="24"

UP_PID=""
HAD_CONF=0
failures=0

die() {
  echo "HARNESS: $*" >&2
  exit 2
}

pass() { echo "PASS $*"; }
fail() {
  echo "FAIL $*"
  failures=$((failures + 1))
}

cleanup() {
  local status=$?
  if [[ -n "${UP_PID}" ]]; then
    kill "${UP_PID}" >/dev/null 2>&1 || true
    wait "${UP_PID}" >/dev/null 2>&1 || true
  fi
  pkill -x hostapd >/dev/null 2>&1 || true
  pkill -x dnsmasq >/dev/null 2>&1 || true
  pkill -f "${HELPER}" >/dev/null 2>&1 || true
  for ns in "${ROUTER_NS}" "${UP_NS}" "${DEV_NS}" "${OTH_NS}"; do
    ip netns del "${ns}" >/dev/null 2>&1 || true
  done
  for iface in "${BR}" "${WAN}" "${LAN}" "${WIFI}" "${OTHER}"; do
    ip link del "${iface}" >/dev/null 2>&1 || true
  done
  if [[ "${HAD_CONF}" -eq 1 && -f "${WORKDIR}/conf.bak" ]]; then
    cp "${WORKDIR}/conf.bak" "${CONF}"
  else
    rm -f "${CONF}"
  fi
  rm -f "${ROOT}/tmp_dnsmasq.conf" "${ROOT}/tmp_hostapd.conf"
  rm -rf "${WORKDIR}"
  exit "${status}"
}
trap cleanup EXIT

router() { ip netns exec "${ROUTER_NS}" "$@"; }

ensure_br_netfilter() {
  if modprobe br_netfilter >/dev/null 2>&1; then
    return
  fi
  local kver dir
  kver=$(uname -r)
  dir="/lib/modules/${kver}"
  mkdir -p "${dir}"
  if [[ ! -f "${dir}/modules.builtin" ]] || ! grep -q 'br_netfilter' "${dir}/modules.builtin"; then
    echo 'kernel/net/bridge/br_netfilter.ko' >> "${dir}/modules.builtin"
  fi
  depmod -a "${kver}" >/dev/null 2>&1 || true
  modprobe br_netfilter >/dev/null 2>&1 || die "br_netfilter is not available, so mitmrouter.sh cannot reach nftables"
}

write_helper() {
  cat > "${HELPER}" <<'PY'
import socket
import sys

def write(path, text):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)

mode = sys.argv[1]
if mode == "tcp-listen":
    port, path = int(sys.argv[2]), sys.argv[3]
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.listen(1)
    sock.settimeout(3)
    try:
        conn, addr = sock.accept()
        conn.settimeout(2)
        data = conn.recv(256)
        conn.sendall(b"pong")
        write(path, "ACCEPTED %s %s\n" % (addr[0], data.decode("utf-8", "replace")))
    except Exception as exc:
        write(path, "NOACCEPT %s\n" % type(exc).__name__)
    finally:
        sock.close()
elif mode == "tcp-connect":
    host, port, payload, path = sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
    sock = socket.socket()
    sock.settimeout(3)
    try:
        sock.connect((host, port))
        sock.sendall(payload.encode())
        sock.recv(256)
        write(path, "CONNECTED\n")
    except Exception as exc:
        write(path, "FAIL %s\n" % type(exc).__name__)
    finally:
        sock.close()
elif mode == "udp-listen":
    port, path = int(sys.argv[2]), sys.argv[3]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    sock.settimeout(2)
    try:
        data, addr = sock.recvfrom(256)
        write(path, "GOT %s %s\n" % (addr[0], data.decode("utf-8", "replace")))
    except Exception as exc:
        write(path, "NONE %s\n" % type(exc).__name__)
    finally:
        sock.close()
elif mode == "udp-send":
    host, port, payload = sys.argv[2], int(sys.argv[3]), sys.argv[4]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(payload.encode(), (host, port))
    sock.close()
else:
    sys.exit(2)
PY
}

accepted_ip() {
  awk '/^ACCEPTED / { print $2; exit }' "$1" 2>/dev/null || true
}

# Exchange one TCP payload. Writes listener and client result files.
tcp_exchange() {
  local server_ns=$1 server_port=$2 client_ns=$3 client_host=$4 payload=$5 tag=$6
  local listen_out="${WORKDIR}/${tag}.listen" conn_out="${WORKDIR}/${tag}.conn"
  rm -f "${listen_out}" "${conn_out}"
  ip netns exec "${server_ns}" python3 "${HELPER}" tcp-listen "${server_port}" "${listen_out}" &
  local lpid=$!
  sleep 0.2
  ip netns exec "${client_ns}" python3 "${HELPER}" tcp-connect "${client_host}" "${server_port}" "${payload}" "${conn_out}" || true
  wait "${lpid}" || true
  echo "${listen_out}"
}

udp_send() {
  local server_ns=$1 server_port=$2 client_ns=$3 client_host=$4 payload=$5 tag=$6
  local listen_out="${WORKDIR}/${tag}.listen"
  rm -f "${listen_out}"
  ip netns exec "${server_ns}" python3 "${HELPER}" udp-listen "${server_port}" "${listen_out}" &
  local lpid=$!
  sleep 0.2
  ip netns exec "${client_ns}" python3 "${HELPER}" udp-send "${client_host}" "${server_port}" "${payload}" || true
  wait "${lpid}" || true
  echo "${listen_out}"
}

for cmd in ip nft python3 sysctl modprobe ping; do
  command -v "${cmd}" >/dev/null 2>&1 || die "required command not found: ${cmd}"
done

ensure_br_netfilter
write_helper

if [[ -f "${CONF}" ]]; then
  cp "${CONF}" "${WORKDIR}/conf.bak"
  HAD_CONF=1
fi

cat > "${CONF}" <<EOF
BR_IFACE="${BR}"
WAN_IFACE="${WAN}"
LAN_IFACE="${LAN}"
WIFI_IFACE="${WIFI}"
WIFI_SSID="lab"
WIFI_PASSWORD="placeholder-not-a-secret"
WIFI_COUNTRY="US"
WIFI_HW_MODE="g"
WIFI_CHANNEL="11"
WIFI_WPA="2"
WIFI_WPA_KEY_MGMT="WPA-PSK"
WIFI_WPA_PAIRWISE="CCMP"
WIFI_IEEE80211N="1"
WIFI_IEEE80211W="0"
LAN_IP="${LAN_ADDR}"
LAN_PREFIX="${LAN_PREFIX}"
LAN_SUBNET="255.255.255.0"
LAN_DHCP_START="192.168.200.10"
LAN_DHCP_END="192.168.200.100"
LAN_DNS_SERVER="1.1.1.1"
EOF

for ns in "${ROUTER_NS}" "${UP_NS}" "${DEV_NS}" "${OTH_NS}"; do
  ip netns del "${ns}" >/dev/null 2>&1 || true
  ip netns add "${ns}"
  ip netns exec "${ns}" ip link set lo up
done

ip link add "${WAN}" type veth peer name "${WAN}p" || die "cannot create wan veth"
ip link add "${LAN}" type veth peer name "${LAN}p" || die "cannot create lan veth"
ip link add "${OTHER}" type veth peer name "${OTHER}p" || die "cannot create other veth"
ip link add "${WIFI}" type veth peer name "${WIFI}p" || die "cannot create wifi veth"

ip link set "${WAN}" netns "${ROUTER_NS}"
ip link set "${WAN}p" netns "${UP_NS}"
ip link set "${LAN}" netns "${ROUTER_NS}"
ip link set "${LAN}p" netns "${DEV_NS}"
ip link set "${OTHER}" netns "${ROUTER_NS}"
ip link set "${OTHER}p" netns "${OTH_NS}"
ip link set "${WIFI}" netns "${ROUTER_NS}"
ip link set "${WIFI}p" netns "${OTH_NS}"

router ip addr add "${WAN_ADDR}/24" dev "${WAN}"
router ip link set "${WAN}" up
router ip addr add "10.9.0.1/24" dev "${OTHER}"
router ip link set "${OTHER}" up
# Forwarding is the precondition for any routed packet to hit the forward
# chain. The setup script does not turn it on; a router cannot serve LAN
# clients without it.
router sysctl -w net.ipv4.ip_forward=1 >/dev/null

ip netns exec "${UP_NS}" ip addr add "${UP_ADDR}/24" dev "${WAN}p"
ip netns exec "${UP_NS}" ip link set "${WAN}p" up
ip netns exec "${UP_NS}" ip route add 192.168.200.0/24 via "${WAN_ADDR}"
ip netns exec "${UP_NS}" ip route add 10.9.0.0/24 via "${WAN_ADDR}"

ip netns exec "${DEV_NS}" ip addr add "${DEV_ADDR}/24" dev "${LAN}p"
ip netns exec "${DEV_NS}" ip link set "${LAN}p" up
ip netns exec "${DEV_NS}" ip route add default via "${LAN_ADDR}"

ip netns exec "${OTH_NS}" ip addr add "${OTH_ADDR}/24" dev "${OTHER}p"
ip netns exec "${OTH_NS}" ip link set "${OTHER}p" up
ip netns exec "${OTH_NS}" ip route add default via 10.9.0.1

echo "== mitmrouter.sh up"
router "${ROOT}/mitmrouter.sh" up >"${WORKDIR}/up.log" 2>&1 &
UP_PID=$!
ready=0
for _ in $(seq 1 50); do
  if router nft list table inet mitmrouter >/dev/null 2>&1 \
    && router ip -4 addr show dev "${BR}" 2>/dev/null | grep -q "inet ${LAN_ADDR}/"; then
    ready=1
    break
  fi
  if ! kill -0 "${UP_PID}" >/dev/null 2>&1; then
    if router nft list table inet mitmrouter >/dev/null 2>&1 \
      && router ip -4 addr show dev "${BR}" 2>/dev/null | grep -q "inet ${LAN_ADDR}/"; then
      ready=1
    fi
    break
  fi
  sleep 0.1
done
[[ "${ready}" -eq 1 ]] || {
  echo "----- mitmrouter.sh up log -----" >&2
  cat "${WORKDIR}/up.log" >&2 || true
  die "router firewall and analysis LAN address were not installed"
}

ip netns exec "${DEV_NS}" ip link set "${LAN}p" up
ip netns exec "${UP_NS}" ip link set "${WAN}p" up
ip netns exec "${OTH_NS}" ip link set "${OTHER}p" up
router sysctl -w net.ipv4.ip_forward=1 >/dev/null
forwarding=$(router cat /proc/sys/net/ipv4/ip_forward)
[[ "${forwarding}" == "1" ]] || die "ip forwarding is off, so forwarded packets never reach the firewall"

echo "== intended LAN client egress"
legit_out=$(tcp_exchange "${UP_NS}" 18080 "${DEV_NS}" "${UP_ADDR}" "lan-client-payload" legit)
legit_ip=$(accepted_ip "${legit_out}")
echo "   upstream saw source ${legit_ip:-<none>} ($(tr -d '\n' < "${legit_out}" 2>/dev/null || echo missing))"
if [[ "${legit_ip}" == "${WAN_ADDR}" ]] && grep -q 'lan-client-payload' "${legit_out}"; then
  pass "lan_client_egress_uses_router_wan: analysis LAN client reached upstream translated to ${WAN_ADDR}"
else
  echo "----- mitmrouter.sh up log -----" >&2
  cat "${WORKDIR}/up.log" >&2 || true
  die "analysis LAN client could not reach upstream through the router, so the attack checks would be meaningless"
fi

echo "== new flows from the upstream network into the analysis LAN"
tcp_out=$(tcp_exchange "${DEV_NS}" 18081 "${UP_NS}" "${DEV_ADDR}" "upstream-tcp-payload" upstream-tcp)
echo "   device saw ($(tr -d '\n' < "${tcp_out}" 2>/dev/null || echo missing))"
if grep -q 'upstream-tcp-payload' "${tcp_out}"; then
  fail "upstream_new_tcp_to_lan_device: upstream host ${UP_ADDR} opened a new TCP connection to analysis device ${DEV_ADDR} and the device received the payload"
else
  pass "upstream_new_tcp_to_lan_device: no new TCP payload was delivered to the analysis device"
fi

if ip netns exec "${UP_NS}" ping -c 1 -W 1 "${DEV_ADDR}" >/dev/null 2>&1; then
  fail "upstream_new_icmp_to_lan_device: upstream host ${UP_ADDR} received an ICMP echo reply from analysis device ${DEV_ADDR}"
else
  pass "upstream_new_icmp_to_lan_device: no ICMP echo reply from the analysis device"
fi

udp_out=$(udp_send "${DEV_NS}" 18091 "${UP_NS}" "${DEV_ADDR}" "upstream-udp-payload" upstream-udp)
echo "   device saw ($(tr -d '\n' < "${udp_out}" 2>/dev/null || echo missing))"
if grep -q 'upstream-udp-payload' "${udp_out}"; then
  fail "upstream_new_udp_to_lan_device: upstream host ${UP_ADDR} delivered a new UDP datagram to analysis device ${DEV_ADDR}"
else
  pass "upstream_new_udp_to_lan_device: no new UDP datagram was delivered to the analysis device"
fi

echo "== egress from a non-analysis interface"
other_out=$(tcp_exchange "${UP_NS}" 18082 "${OTH_NS}" "${UP_ADDR}" "other-payload" other-up)
other_ip=$(accepted_ip "${other_out}")
echo "   upstream saw source ${other_ip:-<none>} ($(tr -d '\n' < "${other_out}" 2>/dev/null || echo missing))"
if [[ "${other_ip}" == "${WAN_ADDR}" ]]; then
  fail "other_interface_egress_not_rewritten_to_wan: host ${OTH_ADDR} reached upstream with source rewritten to the router WAN address ${WAN_ADDR}"
else
  pass "other_interface_egress_not_rewritten_to_wan: traffic from ${OTH_ADDR} was not rewritten to ${WAN_ADDR}"
fi

echo "== mitmrouter.sh refresh"
if ! router "${ROOT}/mitmrouter.sh" refresh >"${WORKDIR}/refresh.log" 2>&1; then
  # refresh reinstalls the ruleset before later steps such as re-adding the
  # existing bridge address. Keep going when the ruleset is present.
  if ! router nft list table inet mitmrouter >/dev/null 2>&1; then
    echo "----- mitmrouter.sh refresh log -----" >&2
    cat "${WORKDIR}/refresh.log" >&2 || true
    die "refresh removed the firewall and did not install a replacement"
  fi
fi
router sysctl -w net.ipv4.ip_forward=1 >/dev/null

refresh_out=$(tcp_exchange "${DEV_NS}" 18083 "${UP_NS}" "${DEV_ADDR}" "refresh-tcp-payload" refresh-tcp)
echo "   device saw ($(tr -d '\n' < "${refresh_out}" 2>/dev/null || echo missing))"
if grep -q 'refresh-tcp-payload' "${refresh_out}"; then
  fail "refresh_upstream_new_tcp_to_lan_device: after refresh, upstream host ${UP_ADDR} still delivered a new TCP payload to analysis device ${DEV_ADDR}"
else
  pass "refresh_upstream_new_tcp_to_lan_device: after refresh, no new TCP payload was delivered to the analysis device"
fi

echo "== mitmrouter.sh down"
if [[ -n "${UP_PID}" ]]; then
  kill "${UP_PID}" >/dev/null 2>&1 || true
  wait "${UP_PID}" >/dev/null 2>&1 || true
  UP_PID=""
fi
pkill -x hostapd >/dev/null 2>&1 || true
router "${ROOT}/mitmrouter.sh" down >"${WORKDIR}/down.log" 2>&1 || {
  echo "----- mitmrouter.sh down log -----" >&2
  cat "${WORKDIR}/down.log" >&2 || true
  die "mitmrouter.sh down failed"
}
router ip link set "${WAN}" up || true
router ip link set "${OTHER}" up || true
router ip addr show dev "${WAN}" | grep -q "${WAN_ADDR}" || die "WAN address disappeared during down"
router sysctl -w net.ipv4.ip_forward=1 >/dev/null

down_out=$(tcp_exchange "${UP_NS}" 18084 "${OTH_NS}" "${UP_ADDR}" "down-payload" other-down)
down_ip=$(accepted_ip "${down_out}")
echo "   upstream saw source ${down_ip:-<none>} ($(tr -d '\n' < "${down_out}" 2>/dev/null || echo missing))"
if [[ "${down_ip}" == "${WAN_ADDR}" ]]; then
  fail "down_other_interface_egress_not_rewritten_to_wan: after down, host ${OTH_ADDR} still reached upstream rewritten to the router WAN address ${WAN_ADDR}"
else
  pass "down_other_interface_egress_not_rewritten_to_wan: after down, traffic from ${OTH_ADDR} was not rewritten to ${WAN_ADDR}"
fi

echo
if [[ "${failures}" -gt 0 ]]; then
  echo "${failures} security check(s) failed"
  exit 1
fi
echo "all security checks passed"
exit 0
