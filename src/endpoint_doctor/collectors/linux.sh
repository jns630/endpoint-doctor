#!/usr/bin/env bash
# Collect a normalized Linux endpoint health snapshot as JSON on stdout.
set -euo pipefail

hostname_val="$(hostname 2>/dev/null || echo 'unknown')"
collected_at="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
os_version="$(uname -sr 2>/dev/null || echo 'Linux')"

if [ -f /etc/os-release ]; then
  # shellcheck disable=SC1091
  pretty_name="$(. /etc/os-release && printf '%s' "${PRETTY_NAME:-}")"
  if [ -n "$pretty_name" ]; then
    os_version="$pretty_name ($(uname -r))"
  fi
fi

# Collect critical services (if systemd is available)
services_json="[]"
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  default_services=("ssh" "sshd" "cron" "systemd-journald" "NetworkManager")
  svc_entries=""
  for svc in "${default_services[@]}"; do
    if systemctl list-unit-files "${svc}.service" >/dev/null 2>&1 && \
       systemctl list-unit-files "${svc}.service" | grep -q "${svc}.service"; then
      state="$(systemctl is-active "${svc}.service" 2>/dev/null || true)"
      case "$state" in
        active) norm="running" ;;
        inactive) norm="stopped" ;;
        failed) norm="failed" ;;
        *) norm="unknown" ;;
      esac
      entry="$(printf '{"name":"%s","status":"%s","critical":true}' "$svc" "$norm")"
      svc_entries="${svc_entries:+${svc_entries},}${entry}"
    fi
  done
  services_json="[${svc_entries}]"
fi

# Collect disk usage via POSIX df -P -k (portable, avoids tmpfs/devtmpfs noise)
disks_json="$(python3 - <<'PY'
import json, subprocess

disks = []
try:
    out = subprocess.check_output(["df", "-P", "-k"], text=True, stderr=subprocess.DEVNULL)
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        fs, total_k, used_k, avail_k, pct, mount = parts[:6]
        if fs in {"tmpfs", "devtmpfs", "overlay", "squashfs"} or not mount.startswith("/"):
            continue
        total_gb = round(int(total_k) / (1024 * 1024), 2)
        free_gb = round(int(avail_k) / (1024 * 1024), 2)
        used_pct = float(pct.rstrip("%")) if pct.endswith("%") else 0.0
        if total_gb > 0:
            disks.append({
                "mount": mount,
                "used_pct": used_pct,
                "total_gb": total_gb,
                "free_gb": free_gb,
            })
except Exception:
    pass
print(json.dumps(disks))
PY
)"

# Collect journald error/critical counts from last 24 hours
error_count=0
critical_count=0
if command -v journalctl >/dev/null 2>&1; then
  error_count="$(journalctl -p err --since '24 hours ago' --no-pager -q 2>/dev/null | wc -l | tr -d ' ' || echo 0)"
  critical_count="$(journalctl -p crit --since '24 hours ago' --no-pager -q 2>/dev/null | wc -l | tr -d ' ' || echo 0)"
fi

# Pending updates & reboot status
pending_updates=0
if command -v apt >/dev/null 2>&1; then
  pending_updates="$(apt list --upgradable 2>/dev/null | grep -c 'upgradable' || echo 0)"
fi
reboot_required=false
if [ -f /var/run/reboot-required ]; then
  reboot_required=true
fi

python3 - <<PY
import json

payload = {
    "hostname": """${hostname_val}""",
    "os_family": "linux",
    "collected_at": """${collected_at}""",
    "services": json.loads("""${services_json}"""),
    "disks": json.loads("""${disks_json}"""),
    "network": [],
    "tls": [],
    "events": {
        "error_count_24h": int("${error_count}" or 0),
        "critical_count_24h": int("${critical_count}" or 0),
        "top_sources": [],
    },
    "patch_state": {
        "pending_updates": int("${pending_updates}" or 0),
        "reboot_required": "${reboot_required}" == "true",
        "driver_errors": [],
        "os_version": """${os_version}""",
        "last_patch_date": None,
    },
}
print(json.dumps(payload, indent=2))
PY
