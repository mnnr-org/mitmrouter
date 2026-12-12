#!/usr/bin/env bash
# Spec for Wi-Fi passphrase files created by mitmrouter.sh.
# These checks fail until every file that holds the passphrase is owner-only
# and shutdown removes the generated hostapd and dnsmasq files.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PASSPHRASE_PLACEHOLDER='PLACEHOLDER_WIFI_PASSPHRASE'
failures=0
workdirs=()

pass() { printf 'PASS: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*"; failures=$((failures + 1)); }

cleanup() {
  local dir
  for dir in "${workdirs[@]+"${workdirs[@]}"}"; do
    rm -rf "$dir"
  done
}
trap cleanup EXIT

install_stubs() {
  local dir=$1/stubs
  local cmd
  mkdir -p "$dir"
  chmod 755 "$dir"
  for cmd in sudo pkill ip modprobe sysctl nft dnsmasq hostapd; do
    case "$cmd" in
      sudo)
        cat > "$dir/sudo" <<'EOF'
#!/bin/sh
exec "$@"
EOF
        ;;
      hostapd)
        cat > "$dir/hostapd" <<'EOF'
#!/bin/sh
if [ -n "${HOSTAPD_STUB_LOG:-}" ]; then
  printf '%s\n' "$*" >> "$HOSTAPD_STUB_LOG"
fi
exit 0
EOF
        ;;
      *)
        printf '#!/bin/sh\nexit 0\n' > "$dir/$cmd"
        ;;
    esac
    chmod 755 "$dir/$cmd"
  done
}

new_workdir() {
  local dir
  dir=$(mktemp -d /tmp/mitmrouter-passphrase.XXXXXX)
  chmod 755 "$dir"
  workdirs+=("$dir")
  cp "$ROOT/mitmrouter.sh" "$dir/mitmrouter.sh"
  chmod 755 "$dir/mitmrouter.sh"
  install_stubs "$dir"
  printf 'sentinel\n' > "$dir/sentinel_world_readable"
  chmod 644 "$dir/sentinel_world_readable"
  printf '%s\n' "$dir"
}

write_router_config() {
  local dest=$1
  cat > "$dest" <<EOF
BR_IFACE="br-mitm-test"
WAN_IFACE="wan-mitm-test"
LAN_IFACE="lan-mitm-test"
WIFI_IFACE="wlan-mitm-test"
WIFI_SSID="mitm-test-ssid"
WIFI_PASSWORD="${PASSPHRASE_PLACEHOLDER}"
WIFI_COUNTRY="US"
WIFI_HW_MODE="g"
WIFI_CHANNEL="11"
WIFI_WPA="2"
WIFI_WPA_KEY_MGMT="WPA-PSK"
WIFI_WPA_PAIRWISE="CCMP"
WIFI_IEEE80211N="1"
WIFI_IEEE80211W="0"
LAN_IP="192.168.200.1"
LAN_PREFIX="24"
LAN_SUBNET="255.255.255.0"
LAN_DHCP_START="192.168.200.10"
LAN_DHCP_END="192.168.200.100"
LAN_DNS_SERVER="192.0.2.53"
EOF
}

run_router() {
  local dir=$1
  local action=$2
  local rc=0
  PATH="$dir/stubs:${PATH}" HOSTAPD_STUB_LOG="$dir/hostapd-invocations.log" \
    "$dir/mitmrouter.sh" "$action" >"$dir/script-output.txt" 2>&1 || rc=$?
  printf '%s\n' "$rc"
}

assert_setup_traversable() {
  local dir=$1
  if /usr/bin/sudo -n runuser -u nobody -- cat "$dir/sentinel_world_readable" >/dev/null 2>&1; then
    return 0
  fi
  printf 'ERROR: a local user cannot read a world-readable file in %s\n' "$dir" >&2
  exit 2
}

assert_owner_only() {
  local file=$1
  local label=$2
  local mode=$((8#$(stat -c '%a' "$file")))
  if (( (mode & 077) == 0 )); then
    pass "$label mode $(stat -c '%a' "$file") is owner-only"
  else
    fail "$label mode $(stat -c '%a' "$file") is readable by group or other"
  fi
}

assert_nobody_cannot_read() {
  local file=$1
  local label=$2
  local out err
  out=$(mktemp)
  err=$(mktemp)
  if /usr/bin/sudo -n runuser -u nobody -- cat "$file" >"$out" 2>"$err"; then
    fail "local user read $label"
  else
    pass "local user cannot read $label"
  fi
  rm -f "$out" "$err"
}

assert_passphrase_line() {
  local file=$1
  local label=$2
  if grep -F -x -q "wpa_passphrase=${PASSPHRASE_PLACEHOLDER}" "$file"; then
    pass "$label contains the configured passphrase"
  else
    fail "$label is missing the configured passphrase"
  fi
}

assert_hostapd_invoked() {
  local dir=$1
  local label=$2
  if [[ -f "$dir/hostapd-invocations.log" ]] && grep -F -q 'tmp_hostapd.conf' "$dir/hostapd-invocations.log"; then
    pass "$label starts hostapd with the generated config"
  else
    fail "$label did not start hostapd with the generated config"
  fi
}

assert_passphrase_files_owner_only() {
  local dir=$1
  local label=$2
  local found=0
  local file
  while IFS= read -r -d '' file; do
    case "$file" in
      */mitmrouter.conf.example|*/sentinel_world_readable|*/stubs/*|*/script-output.txt|*/hostapd-invocations.log)
        continue
        ;;
    esac
    found=1
    assert_owner_only "$file" "$label $(basename "$file")"
    assert_nobody_cannot_read "$file" "$label $(basename "$file")"
  done < <(grep -R -F -l -Z -- "$PASSPHRASE_PLACEHOLDER" "$dir" 2>/dev/null || true)
  if (( found == 0 )); then
    fail "$label did not write the passphrase anywhere"
  fi
}

test_script_copy_of_router_config_is_owner_only() {
  local dir rc
  dir=$(new_workdir)
  write_router_config "$dir/mitmrouter.conf.example"
  chmod 644 "$dir/mitmrouter.conf.example"
  rc=$(run_router "$dir" up)
  assert_setup_traversable "$dir"
  if [[ ! -f "$dir/mitmrouter.conf" ]]; then
    fail "autocreate did not copy the router config (exit $rc)"
    return
  fi
  assert_owner_only "$dir/mitmrouter.conf" "autocreated mitmrouter.conf"
  assert_nobody_cannot_read "$dir/mitmrouter.conf" "autocreated mitmrouter.conf"
  if grep -F -q "$PASSPHRASE_PLACEHOLDER" "$dir/mitmrouter.conf"; then
    pass "autocreated mitmrouter.conf kept the passphrase from the example"
  else
    fail "autocreated mitmrouter.conf dropped the passphrase"
  fi
}

test_action_writes_owner_only_hostapd() {
  local action=$1
  local dir rc
  dir=$(new_workdir)
  write_router_config "$dir/mitmrouter.conf"
  chmod 600 "$dir/mitmrouter.conf"
  rc=$(run_router "$dir" "$action")
  assert_setup_traversable "$dir"
  if (( rc != 0 )); then
    fail "$action exited $rc"
    return
  fi
  if [[ ! -f "$dir/tmp_hostapd.conf" ]]; then
    fail "$action did not create tmp_hostapd.conf"
    return
  fi
  assert_passphrase_line "$dir/tmp_hostapd.conf" "$action tmp_hostapd.conf"
  assert_hostapd_invoked "$dir" "$action"
  assert_passphrase_files_owner_only "$dir" "$action"
}

test_action_tightens_existing_hostapd() {
  local action=$1
  local dir rc
  dir=$(new_workdir)
  write_router_config "$dir/mitmrouter.conf"
  chmod 600 "$dir/mitmrouter.conf"
  printf 'wpa_passphrase=STALE_SHOULD_BE_REPLACED\n' > "$dir/tmp_hostapd.conf"
  chmod 644 "$dir/tmp_hostapd.conf"
  rc=$(run_router "$dir" "$action")
  assert_setup_traversable "$dir"
  if (( rc != 0 )); then
    fail "$action exited $rc while rewriting tmp_hostapd.conf"
    return
  fi
  if grep -F -q 'STALE_SHOULD_BE_REPLACED' "$dir/tmp_hostapd.conf"; then
    fail "$action left a stale tmp_hostapd.conf in place"
  else
    pass "$action rewrote the existing tmp_hostapd.conf"
  fi
  assert_passphrase_line "$dir/tmp_hostapd.conf" "$action rewritten tmp_hostapd.conf"
  assert_owner_only "$dir/tmp_hostapd.conf" "$action rewritten tmp_hostapd.conf"
  assert_nobody_cannot_read "$dir/tmp_hostapd.conf" "$action rewritten tmp_hostapd.conf"
}

test_action_tightens_existing_router_config() {
  local action=$1
  local dir rc
  dir=$(new_workdir)
  write_router_config "$dir/mitmrouter.conf"
  chmod 644 "$dir/mitmrouter.conf"
  rc=$(run_router "$dir" "$action")
  assert_setup_traversable "$dir"
  if (( rc != 0 )); then
    fail "$action exited $rc while a world-readable config was in place"
    return
  fi
  assert_passphrase_files_owner_only "$dir" "$action"
}

test_down_removes_generated_files() {
  local dir rc
  dir=$(new_workdir)
  write_router_config "$dir/mitmrouter.conf"
  chmod 600 "$dir/mitmrouter.conf"
  rc=$(run_router "$dir" up)
  if (( rc != 0 )); then
    fail "up before down exited $rc"
    return
  fi
  if [[ ! -f "$dir/tmp_hostapd.conf" || ! -f "$dir/tmp_dnsmasq.conf" ]]; then
    fail "up did not create the generated files down is supposed to remove"
    return
  fi
  assert_passphrase_line "$dir/tmp_hostapd.conf" "up before down tmp_hostapd.conf"
  rc=$(run_router "$dir" down)
  if (( rc != 0 )); then
    fail "down exited $rc"
  fi
  if [[ -e "$dir/tmp_hostapd.conf" ]]; then
    fail "down left tmp_hostapd.conf on disk (mode $(stat -c '%a' "$dir/tmp_hostapd.conf"))"
  else
    pass "down removed tmp_hostapd.conf"
  fi
  if [[ -e "$dir/tmp_dnsmasq.conf" ]]; then
    fail "down left tmp_dnsmasq.conf on disk (mode $(stat -c '%a' "$dir/tmp_dnsmasq.conf"))"
  else
    pass "down removed tmp_dnsmasq.conf"
  fi
  if [[ -f "$dir/mitmrouter.conf" ]]; then
    pass "down kept the operator router config"
  else
    fail "down removed the operator router config"
  fi
  local file leftover=0
  while IFS= read -r -d '' file; do
    case "$file" in
      */mitmrouter.conf)
        ;;
      *)
        leftover=1
        fail "down left the passphrase in ${file#"$dir"/}"
        ;;
    esac
  done < <(grep -R -F -l -Z -- "$PASSPHRASE_PLACEHOLDER" "$dir" 2>/dev/null || true)
  if (( leftover == 0 )); then
    pass "after down the passphrase remains only in the operator config"
  fi
}

umask 022
test_script_copy_of_router_config_is_owner_only
test_action_writes_owner_only_hostapd up
test_action_writes_owner_only_hostapd refresh
test_action_tightens_existing_hostapd up
test_action_tightens_existing_hostapd refresh
test_action_tightens_existing_router_config up
test_action_tightens_existing_router_config refresh
test_down_removes_generated_files

if (( failures > 0 )); then
  printf '%d check(s) failed\n' "$failures"
  exit 1
fi
printf 'all passphrase file checks passed\n'
exit 0
