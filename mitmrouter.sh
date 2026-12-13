#!/bin/bash

set -euo pipefail

DNSMASQ_CONF="tmp_dnsmasq.conf"
HOSTAPD_CONF="tmp_hostapd.conf"

if [ "$#" -ne 1 ]; then
    echo "missing required argument"
    echo "usage: $0 <up|down|refresh>"
    exit 1
fi

ACTION="$1"
case "$ACTION" in
    up|down|refresh) ;;
    *)
        echo "unknown action: $ACTION"
        echo "usage: $0 <up|down|refresh>"
        exit 1
        ;;
esac

SCRIPT_RELATIVE_DIR=$(dirname "${BASH_SOURCE[0]}")
cd "$SCRIPT_RELATIVE_DIR"

CONFIG_FILE="mitmrouter.conf"
if [ ! -f "$CONFIG_FILE" ]; then
    if [ -f "${CONFIG_FILE}.example" ]; then
        cp "${CONFIG_FILE}.example" "$CONFIG_FILE"
        echo "created $CONFIG_FILE from example. edit it and re-run."
        exit 1
    fi
    echo "missing $CONFIG_FILE and ${CONFIG_FILE}.example"
    exit 1
fi
source "$CONFIG_FILE"

echo "== stop router services"
sudo pkill -x wpa_supplicant || true
sudo pkill -x dnsmasq || true

if [ "$ACTION" != "refresh" ]; then
    echo "== reset all network interfaces"
    sudo ip addr flush dev "$LAN_IFACE" 2>/dev/null || true
    sudo ip link set dev "$LAN_IFACE" down 2>/dev/null || true
    sudo ip addr flush dev "$BR_IFACE" 2>/dev/null || true
    sudo ip link set dev "$BR_IFACE" down 2>/dev/null || true
    sudo ip addr flush dev "$WIFI_IFACE" 2>/dev/null || true
    sudo ip link set dev "$WIFI_IFACE" down 2>/dev/null || true
    sudo ip link delete "$BR_IFACE" type bridge 2>/dev/null || true
fi

case "$ACTION" in
    up|refresh)
        echo "== create dnsmasq config file"
        cat > "$DNSMASQ_CONF" <<EOF
interface=${BR_IFACE}
dhcp-range=${LAN_DHCP_START},${LAN_DHCP_END},${LAN_SUBNET},12h
dhcp-option=6,${LAN_DNS_SERVER}
EOF

        echo "== create hostapd config file"
        cat > "$HOSTAPD_CONF" <<EOF
interface=${WIFI_IFACE}
bridge=${BR_IFACE}
ssid=${WIFI_SSID}
country_code=${WIFI_COUNTRY}
hw_mode=${WIFI_HW_MODE}
channel=${WIFI_CHANNEL}
wpa=${WIFI_WPA}
wpa_passphrase=${WIFI_PASSWORD}
wpa_key_mgmt=${WIFI_WPA_KEY_MGMT}
wpa_pairwise=${WIFI_WPA_PAIRWISE}
ieee80211n=${WIFI_IEEE80211N}
ieee80211w=${WIFI_IEEE80211W}
EOF

        if [ "$ACTION" != "refresh" ]; then
            echo "== bring up interfaces and bridge"
            sudo ip link set dev "$WIFI_IFACE" up
            sudo ip link set dev "$WAN_IFACE" up
            sudo ip link set dev "$LAN_IFACE" up
            sudo ip link add name "$BR_IFACE" type bridge
            sudo ip link set dev "$LAN_IFACE" master "$BR_IFACE"
            sudo ip link set dev "$BR_IFACE" up
        fi

        echo "== ensure bridge netfilter module is loaded"
        sudo modprobe br_netfilter
        sudo sysctl -w net.bridge.bridge-nf-call-iptables=1
        sudo sysctl -w net.bridge.bridge-nf-call-ip6tables=1

        echo "== setup nftables ruleset"
        # Declaring, deleting and redefining the table in one batch swaps the
        # ruleset atomically, so a refresh never leaves the LAN unfiltered.
        # The forward chain keeps policy accept so forwarding between other
        # host interfaces (e.g. container bridges) is left to their own rules;
        # anything entering or leaving the bridge is dropped unless allowed.
        sudo nft -f - <<EOF
table inet mitmrouter
delete table inet mitmrouter
table inet mitmrouter {
    chain forward {
        type filter hook forward priority filter; policy accept;
        ct state related,established accept
        iifname "$BR_IFACE" oifname "$WAN_IFACE" accept
        iifname "$BR_IFACE" oifname "$BR_IFACE" accept
        oifname "$BR_IFACE" drop
        iifname "$BR_IFACE" drop
    }
    chain prerouting {
        type nat hook prerouting priority dstnat;
        # optional mitm rules
        # iifname "$BR_IFACE" ip daddr 1.2.3.4 tcp dport 443 redirect to :8081
    }
    chain postrouting {
        type nat hook postrouting priority srcnat;
        iifname "$BR_IFACE" oifname "$WAN_IFACE" masquerade
    }
}
EOF

        echo "== setting static IP on bridge interface"
        sudo ip addr add "$LAN_IP/$LAN_PREFIX" dev "$BR_IFACE"

        echo "== starting dnsmasq"
        sudo dnsmasq -C "$DNSMASQ_CONF"

        echo "== starting hostapd"
        sudo hostapd "$HOSTAPD_CONF"
        ;;
    down)
        echo "== remove nftables ruleset"
        sudo nft delete table inet mitmrouter 2>/dev/null || true
        ;;
esac
