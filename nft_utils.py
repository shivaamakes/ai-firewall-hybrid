"""nftables wrapper: blocklist (with expiry), quarantine rate-limit set, whitelist.

Changes vs v1:
  * every IP is validated with `ipaddress` (no injection into nft commands, no junk in files)
  * protected addresses (loopback, link-local, multicast, this host's own IPs, whitelist) can never be blocked
  * blocks have an expiry (nft `timeout`), so a spoofed or mistaken block heals itself
  * QUARANTINE is now enforceable: quarantined sources are rate-limited, not dropped
  * saved blocklist is re-applied to the kernel at startup (`ensure_nft_setup()`), fixing the "reboot clears
    nftables but the file still says blocked" gap
NOTE: kernel changes need root; without root decisions are only recorded in the text files (dry-run).
"""
import ipaddress
import os
import socket
import subprocess
import time

TABLE_NAME = "ai_firewall"
CHAIN_NAME = "input"
SET_BLOCK = "blocked_ips"
SET_QUARANTINE = "quarantine_ips"
SET_WHITELIST = "whitelist_ips"

BLOCKLIST_FILE = "blocked_ips.txt"          # lines: "ip,expiry_epoch" (0 = permanent)
QUARANTINE_FILE = "quarantine_ips.txt"
WHITELIST_FILE = "whitelist_ips.txt"

DEFAULT_BLOCK_SECONDS = 3600
DEFAULT_QUARANTINE_SECONDS = 300
QUARANTINE_RATE = "20/second"

DEFAULT_RULES = [
    f"add rule inet {TABLE_NAME} {CHAIN_NAME} ip saddr @{SET_WHITELIST} accept",
    f"add rule inet {TABLE_NAME} {CHAIN_NAME} ip saddr @{SET_BLOCK} drop",
    f"add rule inet {TABLE_NAME} {CHAIN_NAME} ip saddr @{SET_QUARANTINE} limit rate over {QUARANTINE_RATE} drop",
]


# ----------------------------------------------------------------------------- helpers
def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def valid_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(str(ip).strip()).version == 4
    except ValueError:
        return False


def valid_ip_or_cidr(value: str) -> bool:
    try:
        return ipaddress.ip_network(str(value).strip(), strict=False).version == 4
    except ValueError:
        return False


_local_cache = {"t": 0.0, "ips": set()}


def local_ips() -> set:
    """IPv4 addresses owned by this machine (cached 30 s)."""
    if time.time() - _local_cache["t"] < 30:
        return _local_cache["ips"]
    ips = {"127.0.0.1"}
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr"], capture_output=True, text=True, timeout=3).stdout
        for line in out.splitlines():
            parts = line.split()
            if "inet" in parts:
                ips.add(parts[parts.index("inet") + 1].split("/")[0])
    except Exception:
        try:
            ips.update(socket.gethostbyname_ex(socket.gethostname())[2])
        except Exception:
            pass
    _local_cache.update(t=time.time(), ips=ips)
    return ips


def is_protected(ip: str) -> bool:
    """True if blocking this address would be harmful (loopback, own IP, multicast, link-local, whitelist)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if a.is_loopback or a.is_multicast or a.is_link_local or a.is_unspecified or a.is_reserved:
        return True
    if ip in local_ips() or str(a) == "255.255.255.255":
        return True
    return ip_in_list(ip, list_whitelist_ips())


def ip_in_list(ip: str, entries) -> bool:
    a = ipaddress.ip_address(ip)
    for e in entries:
        try:
            if a in ipaddress.ip_network(e, strict=False):
                return True
        except ValueError:
            continue
    return False


def _run_nft(args):
    """Run nft with an argument list (no shell). Returns stdout; 'exists' errors are ignored."""
    if isinstance(args, str):
        args = args.split()
    try:
        done = subprocess.run(["nft"] + args, check=True, capture_output=True, text=True)
        return done.stdout
    except FileNotFoundError:
        raise RuntimeError("nft command not found; please install nftables")
    except subprocess.CalledProcessError as e:
        if "exists" in e.stderr or "already" in e.stderr:
            return e.stderr
        raise


def _read_entries(path):
    """-> {ip_or_cidr: expiry_epoch}; accepts the old plain-IP format. Expired entries are dropped."""
    out = {}
    if not os.path.exists(path):
        return out
    now = time.time()
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            ip, _, exp = line.partition(",")
            ip = ip.strip()
            try:
                exp = float(exp) if exp else 0.0
            except ValueError:
                exp = 0.0
            if exp and exp < now:
                continue
            if valid_ip_or_cidr(ip):
                out[ip] = exp
    return out


def _write_entries(path, entries):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        for ip, exp in sorted(entries.items()):
            f.write(f"{ip},{int(exp)}\n")
    os.replace(tmp, path)


# ----------------------------------------------------------------------------- setup
def ensure_nft_setup(reapply_saved: bool = True):
    """Create table/chain/sets/rules (idempotent) and re-apply saved entries to the kernel."""
    steps = [
        f"add table inet {TABLE_NAME}",
        f"add chain inet {TABLE_NAME} {CHAIN_NAME} {{ type filter hook input priority 0 ; policy accept ; }}",
        f"add set inet {TABLE_NAME} {SET_BLOCK} {{ type ipv4_addr ; flags timeout ; }}",
        f"add set inet {TABLE_NAME} {SET_QUARANTINE} {{ type ipv4_addr ; flags timeout ; }}",
        f"add set inet {TABLE_NAME} {SET_WHITELIST} {{ type ipv4_addr ; flags interval ; }}",
    ]
    for s in steps:
        _run_nft(s)
    existing = _run_nft(f"list chain inet {TABLE_NAME} {CHAIN_NAME}")
    for rule, sname in zip(DEFAULT_RULES, (SET_WHITELIST, SET_BLOCK, SET_QUARANTINE)):
        if f"@{sname}" not in existing:
            _run_nft(rule)
    if reapply_saved:
        now = time.time()
        for ip in _read_entries(WHITELIST_FILE):
            _run_nft(f"add element inet {TABLE_NAME} {SET_WHITELIST} {{ {ip} }}")
        for path, sset in ((BLOCKLIST_FILE, SET_BLOCK), (QUARANTINE_FILE, SET_QUARANTINE)):
            for ip, exp in _read_entries(path).items():
                tmo = f" timeout {max(int(exp - now), 1)}s" if exp else ""
                _run_nft(f"add element inet {TABLE_NAME} {sset} {{ {ip}{tmo} }}")


# ----------------------------------------------------------------------------- lists
def list_blocked_ips():
    return set(_read_entries(BLOCKLIST_FILE))


def list_quarantined_ips():
    return set(_read_entries(QUARANTINE_FILE))


def list_whitelist_ips():
    return set(_read_entries(WHITELIST_FILE))


def _add(path, sset, ip, seconds, *, check_protected=True):
    if not valid_ip_or_cidr(ip):
        return False
    ip = ip.strip()
    if check_protected and is_protected(ip):
        return False
    entries = _read_entries(path)
    if ip in entries:
        return False
    exp = time.time() + seconds if seconds else 0.0
    entries[ip] = exp
    _write_entries(path, entries)
    if is_root():
        try:
            tmo = f" timeout {int(seconds)}s" if seconds else ""
            _run_nft(f"add element inet {TABLE_NAME} {sset} {{ {ip}{tmo} }}")
        except Exception:
            pass
    return True


def _remove(path, sset, ip):
    if not valid_ip_or_cidr(ip):
        return False
    entries = _read_entries(path)
    if ip not in entries:
        return False
    entries.pop(ip)
    _write_entries(path, entries)
    if is_root():
        try:
            _run_nft(f"delete element inet {TABLE_NAME} {sset} {{ {ip} }}")
        except Exception:
            pass
    return True


# ----------------------------------------------------------------------------- public API
def block_ip(ip: str, seconds: int = DEFAULT_BLOCK_SECONDS):
    """Block a source IP for `seconds` (0 = permanent). Returns True if newly recorded."""
    return _add(BLOCKLIST_FILE, SET_BLOCK, ip, seconds)


def unblock_ip(ip: str):
    return _remove(BLOCKLIST_FILE, SET_BLOCK, ip)


def quarantine_ip(ip: str, seconds: int = DEFAULT_QUARANTINE_SECONDS):
    """Rate-limit (not drop) a suspicious source for `seconds`."""
    return _add(QUARANTINE_FILE, SET_QUARANTINE, ip, seconds)


def release_quarantine(ip: str):
    return _remove(QUARANTINE_FILE, SET_QUARANTINE, ip)


def whitelist_ip(ip: str):
    return _add(WHITELIST_FILE, SET_WHITELIST, ip, 0, check_protected=False)


def remove_whitelist_ip(ip: str):
    return _remove(WHITELIST_FILE, SET_WHITELIST, ip)
