#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════════════════╗
║                    G H O S T S H I F T                           ║
║           Network Identity Management Toolkit  v2.0              ║
╠═══════════════════════════════════════════════════════════════════╣
║  Author  : Vineet Pratap Singh                                    ║
║  Email   : vops@tuta.io                                   ║
║  GitHub  : https://github.com/psvim                           ║
║  License : MIT                                                    ║
╚═══════════════════════════════════════════════════════════════════╝
"""

import subprocess, os, sys, re, json, time, random, signal, fcntl
import shutil, socket, hashlib, argparse, platform, textwrap, base64
import ipaddress, threading
from datetime import datetime
from pathlib import Path

# ── compat shim for crontab (optional) ───────────────────────────
try:
    from crontab import CronTab
    CRONTAB_OK = True
except ImportError:
    CRONTAB_OK = False

# ── Platform ──────────────────────────────────────────────────────
SYSTEM    = platform.system()
IS_WIN    = SYSTEM == "Windows"
IS_MAC    = SYSTEM == "Darwin"
IS_LINUX  = SYSTEM == "Linux"
IS_TERMUX = IS_LINUX and "com.termux" in os.environ.get("PREFIX", "")

try:
    import requests as _req
    REQUESTS_OK = True
except ImportError:
    REQUESTS_OK = False

try:
    from cryptography.fernet import Fernet
    CRYPTO_OK = True
except ImportError:
    CRYPTO_OK = False

VERSION = "2.0"

# ── Colour theme ──────────────────────────────────────────────────
class T:
    RESET="\033[0m"; BOLD="\033[1m"; DIM="\033[2m"
    CYAN="\033[96m"; BLUE="\033[94m"; GREEN="\033[92m"
    YELLOW="\033[93m"; RED="\033[91m"; MAGENTA="\033[95m"
    GRAY="\033[90m"; WHITE="\033[97m"; ORANGE="\033[38;5;208m"
    OK=GREEN; WARN=YELLOW; ERR=RED; INFO=CYAN; HDR=BOLD+CYAN

    @staticmethod
    def strip(t): return re.sub(r"\033\[[0-9;]*m","",t)
    @staticmethod
    def ok(m):   print(f"  {T.GREEN}[✔]{T.RESET} {m}")
    @staticmethod
    def warn(m): print(f"  {T.YELLOW}[⚠]{T.RESET} {m}")
    @staticmethod
    def err(m):  print(f"  {T.RED}[✘]{T.RESET} {m}")
    @staticmethod
    def info(m): print(f"  {T.CYAN}[i]{T.RESET} {m}")
    @staticmethod
    def step(m): print(f"  {T.BLUE}[→]{T.RESET} {m}")
    @staticmethod
    def diff(label, old, new):
        print(f"  {T.GRAY}{label:<12}{T.RESET}  {T.RED}{old}{T.RESET}  →  {T.GREEN}{new}{T.RESET}")

if not sys.stdout.isatty():
    for _a in ["RESET","BOLD","DIM","CYAN","BLUE","GREEN","YELLOW",
               "RED","MAGENTA","GRAY","WHITE","ORANGE","OK","WARN","ERR","INFO","HDR"]:
        setattr(T, _a, "")

# ── Banner ─────────────────────────────────────────────────────────
BANNER = f"""{T.CYAN}{T.BOLD}
  ██████╗ ██╗  ██╗ ██████╗ ███████╗████████╗███████╗██╗  ██╗██╗███████╗████████╗
 ██╔════╝ ██║  ██║██╔═══██╗██╔════╝╚══██╔══╝██╔════╝██║  ██║██║██╔════╝╚══██╔══╝
 ██║  ███╗███████║██║   ██║███████╗   ██║   ███████╗███████║██║█████╗     ██║   
 ██║   ██║██╔══██║██║   ██║╚════██║   ██║   ╚════██║██╔══██║██║██╔══╝     ██║   
 ╚██████╔╝██║  ██║╚██████╔╝███████║   ██║   ███████║██║  ██║██║██║        ██║   
  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝╚═╝        ╚═╝   
{T.RESET}{T.GRAY}  Network Identity Management Toolkit · v{VERSION} · vops@tuta.io{T.RESET}
"""

# ── Paths ──────────────────────────────────────────────────────────
CONFIG_DIR  = Path.home()/".ghostshift"
BACKUP_FILE = CONFIG_DIR/"mac_backup.json"
ENC_BACKUP  = CONFIG_DIR/"mac_backup.enc"
KEY_FILE    = CONFIG_DIR/"backup.key"
LOG_FILE    = CONFIG_DIR/"ghostshift.log"
CONFIG_FILE = CONFIG_DIR/"config.json"
LOCK_FILE   = CONFIG_DIR/"ghostshift.lock"
REPORT_DIR  = CONFIG_DIR/"reports"
CONFIG_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

DEFAULT_CFG = {
    "ip_check_urls": [
        "https://api.ipify.org",
        "https://ifconfig.me/ip",
        "https://icanhazip.com",
        "https://checkip.amazonaws.com",
        "https://api4.my-ip.io/ip",
    ],
    "tor_socks":           "socks5://127.0.0.1:9050",
    "connectivity_hosts":  ["8.8.8.8","1.1.1.1","9.9.9.9"],
    "connectivity_timeout": 3,
    "doh_url":             "https://cloudflare-dns.com/dns-query",
    "encrypted_backup":    False,
    "github_raw":          "https://raw.githubusercontent.com/psvim/ghostshift/main/ghostshift.py",
}

def load_cfg():
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE) as f: return {**DEFAULT_CFG, **json.load(f)}
        except Exception: pass
    return dict(DEFAULT_CFG)

def save_cfg(cfg):
    try:
        with open(CONFIG_FILE,"w") as f: json.dump(cfg, f, indent=2)
    except Exception: pass

CFG = load_cfg()

# ── Logger ─────────────────────────────────────────────────────────
_session_log: list[dict] = []   # for HTML report

class _Log:
    def _w(self, lvl, msg):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        entry = {"ts": ts, "lvl": lvl, "msg": T.strip(msg)}
        _session_log.append(entry)
        try:
            with open(LOG_FILE,"a") as f:
                f.write(f"[{ts}] [{lvl}] {T.strip(msg)}\n")
        except Exception: pass
    def info(self,m):  self._w("INFO",m)
    def warn(self,m):  self._w("WARN",m)
    def error(self,m): self._w("ERROR",m)

log = _Log()

# ── Lock file (prevent dual instances) ────────────────────────────
_lock_fh = None

def acquire_lock():
    global _lock_fh
    if IS_WIN: return True   # skip on Windows
    try:
        _lock_fh = open(LOCK_FILE,"w")
        fcntl.flock(_lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _lock_fh.write(str(os.getpid()))
        _lock_fh.flush()
        return True
    except (IOError, OSError):
        return False

def release_lock():
    global _lock_fh
    if _lock_fh:
        try: fcntl.flock(_lock_fh, fcntl.LOCK_UN); _lock_fh.close()
        except Exception: pass
    if LOCK_FILE.exists():
        try: LOCK_FILE.unlink()
        except Exception: pass

# ── Encrypted backup ───────────────────────────────────────────────
def _get_or_create_key() -> bytes:
    if KEY_FILE.exists():
        return KEY_FILE.read_bytes()
    key = Fernet.generate_key()
    KEY_FILE.write_bytes(key)
    KEY_FILE.chmod(0o600)
    return key

def save_backup_encrypted(data: dict):
    if not CRYPTO_OK:
        save_backup_plain(data); return
    key = _get_or_create_key()
    f   = Fernet(key)
    raw = json.dumps({k:v for k,v in data.items() if k!="__sha256"}, sort_keys=True)
    chk = hashlib.sha256(raw.encode()).hexdigest()
    store = dict(data); store["__sha256"] = chk
    token = f.encrypt(json.dumps(store).encode())
    ENC_BACKUP.write_bytes(token)

def load_backup_encrypted() -> dict:
    if not CRYPTO_OK or not ENC_BACKUP.exists():
        return load_backup_plain()
    try:
        key  = _get_or_create_key()
        f    = Fernet(key)
        data = json.loads(f.decrypt(ENC_BACKUP.read_bytes()).decode())
        return data
    except Exception:
        T.warn("Encrypted backup unreadable – falling back to plain.")
        return load_backup_plain()

def save_backup_plain(data: dict):
    raw  = json.dumps({k:v for k,v in data.items() if k!="__sha256"}, sort_keys=True)
    chk  = hashlib.sha256(raw.encode()).hexdigest()
    store = dict(data); store["__sha256"] = chk
    try:
        with open(BACKUP_FILE,"w") as f: json.dump(store, f, indent=2)
    except Exception as e: T.err(f"Backup save failed: {e}")

def load_backup_plain() -> dict:
    if not BACKUP_FILE.exists(): return {}
    try:
        with open(BACKUP_FILE) as f: return json.load(f)
    except Exception: return {}

def load_backup() -> dict:
    return load_backup_encrypted() if (CRYPTO_OK and CFG.get("encrypted_backup")) else load_backup_plain()

def save_backup(data: dict):
    if CRYPTO_OK and CFG.get("encrypted_backup"): save_backup_encrypted(data)
    else: save_backup_plain(data)

def verify_backup(data: dict) -> bool:
    stored = data.get("__sha256")
    if not stored: return True
    raw = json.dumps({k:v for k,v in data.items() if k!="__sha256"}, sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest() == stored

# ── Internet / connectivity ────────────────────────────────────────
def check_internet(timeout=None) -> bool:
    t = timeout or CFG["connectivity_timeout"]
    for host in CFG["connectivity_hosts"]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(t); s.connect((host,53)); s.close()
            return True
        except Exception: continue
    return False

def wait_internet(max_sec=30) -> bool:
    T.step("Checking internet connectivity...")
    dl = time.time()+max_sec; dots=0
    while time.time()<dl:
        if check_internet(): T.ok("Internet reachable."); return True
        print(f"  {T.GRAY}{'.'*(dots%4+1)}{T.RESET}   \r", end="", flush=True)
        dots+=1; time.sleep(2)
    T.warn("Internet not available."); return False

# Bogon / datacenter range check
_BOGON = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
]

def is_bogon(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return any(a in n for n in _BOGON)
    except Exception: return True

def get_external_ip(use_tor=False, retries=3) -> str | None:
    if not REQUESTS_OK: return None
    prx = {"http":CFG["tor_socks"],"https":CFG["tor_socks"]} if use_tor else None
    for attempt in range(retries):
        for url in CFG["ip_check_urls"]:
            try:
                r = _req.get(url, proxies=prx, timeout=7); r.raise_for_status()
                ip = r.text.strip()
                ipaddress.ip_address(ip)
                if not is_bogon(ip): return ip
            except Exception:
                wait = 2 ** attempt
                time.sleep(wait)
                continue
    return None

def get_tor_exit_country(ip: str) -> str:
    if not REQUESTS_OK: return "?"
    try:
        r = _req.get(f"https://ip-api.com/json/{ip}?fields=country,countryCode",timeout=5)
        d = r.json()
        return f"{d.get('country','?')} ({d.get('countryCode','?')})"
    except Exception: return "?"

def get_internal_ip() -> str | None:
    try:
        if IS_WIN:
            out = subprocess.check_output(["ipconfig"],encoding="utf-8",errors="ignore")
            for ip in re.findall(r"IPv4 Address[^\n:]*:\s*([\d.]+)",out):
                if not ip.startswith("169.254."): return ip
        else:
            out = subprocess.check_output(["hostname","-I"],encoding="utf-8",errors="ignore")
            ips = [x for x in out.split() if x and not x.startswith("127.")]
            return ips[0] if ips else None
    except Exception: return None

def ping_latency(host="8.8.8.8") -> str:
    try:
        flag = "-n" if IS_WIN else "-c"
        out  = subprocess.check_output(
            ["ping",flag,"3",host], encoding="utf-8", errors="ignore", timeout=8
        )
        m = re.search(r"(?:avg|rtt)[^=]+=\s*[\d.]+/([\d.]+)", out)
        if m: return f"{m.group(1)} ms"
        m = re.search(r"Average = (\d+)ms", out)
        if m: return f"{m.group(1)} ms"
    except Exception: pass
    return "N/A"

def check_ipv6_leak() -> str | None:
    """Return IPv6 address if leaking, else None."""
    try:
        r = _req.get("https://api6.ipify.org", timeout=5)
        ip = r.text.strip()
        ipaddress.ip_address(ip)
        return ip if ":" in ip else None
    except Exception: return None

def disable_ipv6(iface: str):
    if not IS_LINUX: T.warn("IPv6 disable: Linux only."); return
    try:
        Path(f"/proc/sys/net/ipv6/conf/{iface}/disable_ipv6").write_text("1\n")
        Path(f"/proc/sys/net/ipv6/conf/all/disable_ipv6").write_text("1\n")
        T.ok("IPv6 disabled."); log.info("IPv6 disabled.")
    except Exception as e: T.err(f"IPv6 disable failed: {e}")

def print_ip_status(label="Current", use_tor=False):
    internal = get_internal_ip()
    external = get_external_ip(use_tor=use_tor)
    lbl = f"  {T.GRAY}{label:<12}{T.RESET}"
    if internal: print(f"{lbl} Internal : {T.GREEN}{internal}{T.RESET}")
    if external: print(f"{lbl} External : {T.GREEN}{external}{T.RESET}")
    if not internal and not external: T.warn("Cannot determine IPs.")

# ── Interface helpers ─────────────────────────────────────────────
def list_ifaces() -> list[str]:
    if not (IS_LINUX or IS_TERMUX): return []
    try:
        out = subprocess.check_output(["ip","-o","link","show"],encoding="utf-8",errors="ignore")
        return [re.match(r"\d+:\s+([^:@]+)",l).group(1).strip()
                for l in out.splitlines()
                if re.match(r"\d+:\s+([^:@]+)",l)
                and re.match(r"\d+:\s+([^:@]+)",l).group(1).strip() != "lo"]
    except Exception: return []

def detect_primary() -> str | None:
    if IS_WIN or IS_MAC: return None
    try:
        out = subprocess.check_output(["ip","route","get","8.8.8.8"],encoding="utf-8",errors="ignore")
        m   = re.search(r"dev\s+(\S+)",out)
        if m: return m.group(1)
    except Exception: pass
    ifaces = list_ifaces()
    return ifaces[0] if ifaces else None

def get_mac(iface: str) -> str | None:
    if IS_WIN:
        try:
            out = subprocess.check_output(["getmac","/fo","list","/v"],encoding="utf-8",errors="ignore")
            m   = re.search(r"([0-9A-F]{2}-){5}[0-9A-F]{2}",out,re.I)
            return m.group(0).replace("-",":") if m else None
        except Exception: return None
    if IS_MAC:
        try:
            out = subprocess.check_output(["ifconfig",iface],encoding="utf-8",errors="ignore")
            m   = re.search(r"ether\s+([0-9a-fA-F:]{17})",out)
            return m.group(1) if m else None
        except Exception: return None
    try:
        p = Path(f"/sys/class/net/{iface}/address")
        if p.exists():
            mac = p.read_text().strip()
            if mac: return mac
    except Exception: pass
    try:
        out = subprocess.check_output(["ip","link","show",iface],encoding="utf-8",errors="ignore")
        m   = re.search(r"link/\w+\s+([0-9a-fA-F:]{17})",out)
        return m.group(1) if m else None
    except Exception: return None

# ── Hostname spoof ────────────────────────────────────────────────
_FAKE_HOSTS = [
    "archlinux-pc","ubuntu-desktop","fedora-ws","debian-home","manjaro-laptop",
    "pop-os-box","mint-station","kali-dev","parrot-node","void-box",
]

def spoof_hostname():
    if IS_WIN: T.warn("Hostname spoof: Linux/macOS only."); return
    old = socket.gethostname()
    new = random.choice(_FAKE_HOSTS) + f"-{random.randint(100,999)}"
    try:
        if IS_MAC:
            subprocess.run(["sudo","scutil","--set","HostName",new],check=True)
            subprocess.run(["sudo","scutil","--set","LocalHostName",new],check=True)
        else:
            Path("/etc/hostname").write_text(new+"\n")
            subprocess.run(["hostname",new],check=True)
        T.diff("Hostname", old, new)
        log.info(f"Hostname spoofed: {old} → {new}")
    except Exception as e: T.err(f"Hostname spoof failed: {e}")

# ── MAC generation ────────────────────────────────────────────────
VENDOR_OUIS = [
    "00:1A:2B","00:25:9C","08:00:27","3C:22:FB","AC:DE:48",
    "B8:27:EB","DC:A6:32","E4:5F:01","F0:2F:4B","18:65:90",
    "28:CF:E9","44:D9:E7","70:56:81","9C:35:EB","C0:FF:EE",
    "A4:C3:F0","00:0C:29","50:1A:C5","74:D0:2B","FC:15:B4",
]

def gen_mac(realistic=True) -> str:
    if realistic:
        pfx = random.choice(VENDOR_OUIS)
        sfx = ":".join(f"{random.randint(0,255):02x}" for _ in range(3))
        return f"{pfx}:{sfx}"
    first = (random.randint(0,255) & 0xFE) | 0x02
    return ":".join(f"{b:02x}" for b in [first]+[random.randint(0,255) for _ in range(5)])

# ── Command runner ────────────────────────────────────────────────
def run(*cmd) -> bool:
    try:
        subprocess.run(list(cmd),check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        return True
    except Exception: return False

# ── MAC change ────────────────────────────────────────────────────
def _backup_orig(iface: str, mac: str):
    bk = load_backup()
    if iface not in bk:
        bk[iface] = mac
        save_backup(bk)

def change_mac_linux(iface: str, new_mac: str = None):
    orig = get_mac(iface)
    if not orig: T.err(f"Cannot read MAC for {iface}"); return None,None
    _backup_orig(iface, orig)
    new = new_mac or gen_mac()
    ok  = (run("ip","link","set","dev",iface,"down") and
           run("ip","link","set","dev",iface,"address",new) and
           run("ip","link","set","dev",iface,"up"))
    if not ok:
        ok = (run("ifconfig",iface,"down") and
              run("ifconfig",iface,"hw","ether",new) and
              run("ifconfig",iface,"up"))
    if not ok: T.err("MAC change failed."); return None,None
    log.info(f"MAC changed {iface}: {orig} → {new}")
    return orig, new

def change_mac_macos(iface: str, new_mac: str = None):
    orig = get_mac(iface)
    if not orig: T.err(f"Cannot read MAC for {iface}"); return None,None
    _backup_orig(iface, orig)
    new = new_mac or gen_mac()
    ok  = (run("sudo","ifconfig",iface,"down") and
           run("sudo","ifconfig",iface,"ether",new) and
           run("sudo","ifconfig",iface,"up"))
    if not ok: T.err("MAC change failed on macOS."); return None,None
    log.info(f"MAC changed {iface}: {orig} → {new}")
    return orig, new

def change_mac_windows(new_mac: str = None) -> bool:
    T.warn("Windows: requires Admin + driver support.")
    new = (new_mac or gen_mac()).replace(":","")
    ps  = (f"$a=(Get-NetAdapter|Where Status -eq Up|Select -First 1);"
           f"Set-NetAdapterAdvancedProperty -Name $a.Name "
           f"-RegistryKeyword NetworkAddress -RegistryValue '{new}';"
           f"Restart-NetAdapter -Name $a.Name")
    ok = run("powershell","-Command",ps)
    if ok: log.info(f"Windows MAC change sent: {new}")
    return ok

def revert_mac(iface: str) -> bool:
    bk   = load_backup()
    if not verify_backup(dict(bk)): T.warn("Backup checksum mismatch.")
    orig = bk.get(iface)
    if not orig: T.err(f"No backup for {iface}."); return False
    T.step(f"Reverting {iface} → {orig}")
    if IS_LINUX or IS_TERMUX:
        ok = (run("ip","link","set","dev",iface,"down") and
              run("ip","link","set","dev",iface,"address",orig) and
              run("ip","link","set","dev",iface,"up"))
    elif IS_MAC:
        ok = (run("sudo","ifconfig",iface,"down") and
              run("sudo","ifconfig",iface,"ether",orig) and
              run("sudo","ifconfig",iface,"up"))
    else:
        T.warn("Windows revert: remove NetworkAddress registry key manually."); return False
    if ok: T.ok(f"Reverted to {orig}"); log.info(f"MAC reverted {iface} → {orig}")
    else:  T.err("Revert failed.")
    return ok

def revert_all_macs():
    bk = load_backup()
    entries = {k:v for k,v in bk.items() if k not in ("__sha256",)}
    if not entries: T.warn("No backups stored."); return
    for iface in entries:
        revert_mac(iface)

# ── IP renew ──────────────────────────────────────────────────────
def renew_ip(iface: str = None):
    T.step("Renewing DHCP lease...")
    if IS_WIN:
        run("ipconfig","/release"); run("ipconfig","/renew")
    else:
        done = False
        for client in ["dhclient","dhcpcd"]:
            if shutil.which(client):
                if iface: run(client,"-r",iface); done=run(client,iface)
                else:     run(client,"-r");       done=run(client)
                if done: break
        if not done: T.warn("dhclient/dhcpcd not found.")
    T.ok("DHCP renew complete.")

# ── DNS-over-HTTPS ────────────────────────────────────────────────
def set_doh(iface: str = None):
    """Configure systemd-resolved to use Cloudflare DoH."""
    if not IS_LINUX: T.warn("DoH config: Linux (systemd-resolved) only."); return
    conf = Path("/etc/systemd/resolved.conf")
    try:
        content = conf.read_text() if conf.exists() else "[Resolve]\n"
        if "DNS=1.1.1.1" not in content:
            content += "\n[Resolve]\nDNS=1.1.1.1 1.0.0.1\nDNSOverTLS=yes\nDNSSEC=yes\n"
            conf.write_text(content)
        run("systemctl","restart","systemd-resolved")
        T.ok("DNS-over-HTTPS (Cloudflare) configured.")
        log.info("DoH enabled.")
    except PermissionError: T.err("Need root for DoH config.")
    except Exception as e:  T.err(f"DoH failed: {e}")

# ── Tor ───────────────────────────────────────────────────────────
def tor_installed() -> bool: return bool(shutil.which("tor"))

def tor_running() -> bool:
    try:
        s=socket.socket(); s.settimeout(1); s.connect(("127.0.0.1",9050)); s.close(); return True
    except Exception: pass
    if IS_WIN:
        try: return "tor.exe" in subprocess.check_output(["tasklist"],encoding="utf-8",errors="ignore").lower()
        except Exception: return False
    try:
        return subprocess.check_output(
            ["systemctl","is-active","tor"],encoding="utf-8",errors="ignore").strip() == "active"
    except Exception: pass
    try:
        out = subprocess.check_output(["service","tor","status"],encoding="utf-8",errors="ignore")
        return "active (running)" in out or "is running" in out
    except Exception: return False

def check_tor_connectivity() -> bool:
    """Verify Tor actually works by fetching check.torproject.org."""
    if not REQUESTS_OK: return False
    try:
        prx = {"http":CFG["tor_socks"],"https":CFG["tor_socks"]}
        r   = _req.get("https://check.torproject.org/api/ip",proxies=prx,timeout=10)
        return r.json().get("IsTor",False)
    except Exception: return False

def install_tor() -> bool:
    T.step("Installing Tor...")
    if IS_WIN:   T.err("Download Tor: https://www.torproject.org/download/"); return False
    if IS_TERMUX: ok=run("pkg","install","-y","tor")
    elif IS_MAC:  ok=run("brew","install","tor")
    elif shutil.which("apt-get"):
        run("apt-get","update","-qq"); ok=run("apt-get","install","-y","-qq","tor")
    elif shutil.which("dnf"):    ok=run("dnf","install","-y","tor")
    elif shutil.which("pacman"): ok=run("pacman","-S","--noconfirm","tor")
    elif shutil.which("zypper"): ok=run("zypper","install","-y","tor")
    else: T.err("Unknown package manager."); return False
    if ok: T.ok("Tor installed.")
    else:  T.err("Tor install failed.")
    return ok

_tor_proc = None

def start_tor() -> bool:
    global _tor_proc
    T.step("Starting Tor...")
    if IS_WIN: T.warn("Start Tor manually on Windows."); return False
    if IS_TERMUX:
        _tor_proc = subprocess.Popen(["tor"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        time.sleep(6); return tor_running()
    started = False
    if shutil.which("systemctl"): started=run("systemctl","start","tor")
    if not started: started=run("service","tor","start")
    if not started:
        _tor_proc = subprocess.Popen(["tor"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        time.sleep(6); started=tor_running()
    if started: T.ok("Tor started.")
    else:       T.err("Tor start failed.")
    return started

def stop_tor():
    global _tor_proc
    if not run("systemctl","stop","tor"): run("service","tor","stop")
    if IS_TERMUX: run("pkill","tor")
    if _tor_proc:
        try: _tor_proc.terminate()
        except Exception: pass
        _tor_proc = None

def reload_tor():
    if IS_TERMUX: stop_tor(); time.sleep(1); start_tor(); return
    if not run("systemctl","reload","tor"): run("service","tor","reload")

# ── Watchdog ──────────────────────────────────────────────────────
_watchdog_stop = threading.Event()

def _watchdog(restart_fn):
    while not _watchdog_stop.is_set():
        time.sleep(15)
        if not tor_running():
            T.warn("Watchdog: Tor died – restarting...")
            log.warn("Tor died, watchdog restarting.")
            restart_fn()

def start_watchdog():
    _watchdog_stop.clear()
    t = threading.Thread(target=_watchdog, args=(start_tor,), daemon=True)
    t.start()

def stop_watchdog():
    _watchdog_stop.set()

# ── IP Rotation ───────────────────────────────────────────────────
def ip_rotation_loop(interval: int, count: int = 0, quiet: bool = False):
    sec("IP Rotation via Tor")
    if not quiet:
        T.info("Tor routes through volunteer relays (legitimate public infrastructure).")
        T.info("Exit IPs are public Tor exit nodes.")
    print()
    print_ip_status("Before (real)")

    latency_before = ping_latency()
    if not quiet: T.info(f"Latency before Tor: {latency_before}")

    # IPv6 leak check
    leak = check_ipv6_leak()
    if leak:
        T.warn(f"IPv6 leak detected: {leak}")
        iface = detect_primary()
        if iface and confirm("Disable IPv6 now?"): disable_ipv6(iface)

    if not tor_installed():
        T.warn("Tor not found.")
        if not confirm("Install Tor?"): return
        if not install_tor(): return

    if not tor_running():
        if not start_tor(): return

    T.step("Verifying Tor connectivity...")
    if check_tor_connectivity():
        T.ok("Tor verified via check.torproject.org")
    else:
        T.warn("Could not verify Tor – proceeding anyway.")

    start_watchdog()
    time.sleep(2)
    if not quiet: T.ok(f"Rotating every {interval}s.  Ctrl+C to stop.")
    sep()

    i = 0
    try:
        while True:
            if count and i >= count: break
            i += 1
            reload_tor(); time.sleep(2)
            ip = get_external_ip(use_tor=True, retries=3)
            ts = datetime.now().strftime("%H:%M:%S")
            if ip:
                country = get_tor_exit_country(ip)
                if not quiet:
                    print(f"  {T.GRAY}[{ts}]{T.RESET} {T.GREEN}#{i:<4}{T.RESET}"
                          f"  {T.CYAN}{ip:<18}{T.RESET}  {T.GRAY}{country}{T.RESET}")
                log.info(f"Tor rotation #{i}: {ip} ({country})")
            else:
                if not quiet:
                    print(f"  {T.GRAY}[{ts}]{T.RESET} {T.YELLOW}#{i:<4}{T.RESET}  fetch failed, retrying...")
            time.sleep(max(1, interval-2))
    except KeyboardInterrupt:
        if not quiet: T.warn("Rotation stopped.")
    finally:
        stop_watchdog()
        if not quiet and confirm("\nStop Tor?", default=True):
            stop_tor(); T.ok("Tor stopped.")
        latency_after = ping_latency()
        if not quiet: T.info(f"Latency after: {latency_after}")

# ── systemd ───────────────────────────────────────────────────────
_UNIT = """\
[Unit]
Description=GhostShift – MAC spoof on boot
After=network-pre.target
Before=network.target networking.service

[Service]
Type=oneshot
ExecStart={exe} --mac-spoof --no-ip-renew --iface {iface} --quiet
RemainAfterExit=yes
StandardOutput=journal

[Install]
WantedBy=multi-user.target
"""

def install_service(iface: str):
    if not IS_LINUX: T.err("systemd is Linux-only."); return
    if not shutil.which("systemctl"): T.err("systemctl not found."); return
    exe  = shutil.which("ghostshift") or f"{sys.executable} {Path(__file__).resolve()}"
    unit = Path("/etc/systemd/system/ghostshift.service")
    try:
        unit.write_text(_UNIT.format(exe=exe, iface=iface))
        run("systemctl","daemon-reload")
        run("systemctl","enable","ghostshift.service")
        T.ok(f"Installed: {unit}")
        T.ok("Enabled on boot.  Start: systemctl start ghostshift")
        log.info("systemd service installed.")
    except PermissionError: T.err("Need root.")
    except Exception as e:  T.err(f"Install failed: {e}")

def uninstall_service():
    if not IS_LINUX: return
    unit = Path("/etc/systemd/system/ghostshift.service")
    try:
        run("systemctl","disable","ghostshift.service")
        if unit.exists(): unit.unlink()
        run("systemctl","daemon-reload")
        T.ok("Service removed."); log.info("systemd service uninstalled.")
    except Exception as e: T.err(f"Uninstall failed: {e}")

# ── Cron scheduler ────────────────────────────────────────────────
def setup_cron(hours: int, iface: str):
    if not IS_LINUX and not IS_MAC:
        T.err("Cron scheduling: Linux/macOS only."); return
    exe = shutil.which("ghostshift") or f"{sys.executable} {Path(__file__).resolve()}"
    cmd = f"{exe} --mac-spoof --iface {iface} --quiet --no-ip-renew"
    if CRONTAB_OK:
        try:
            cron = CronTab(user=True)
            cron.remove_all(comment="ghostshift")
            job = cron.new(command=cmd, comment="ghostshift")
            job.setall(f"0 */{hours} * * *")
            cron.write()
            T.ok(f"Cron job set: every {hours}h → {cmd}")
            log.info(f"Cron installed: every {hours}h")
            return
        except Exception as e:
            T.warn(f"python-crontab failed ({e}), using crontab -l fallback.")
    # fallback: raw crontab
    try:
        existing = subprocess.check_output(["crontab","-l"],encoding="utf-8",errors="ignore")
    except Exception: existing=""
    existing = "\n".join(l for l in existing.splitlines() if "ghostshift" not in l)
    entry    = f"0 */{hours} * * * {cmd}  # ghostshift"
    new_tab  = existing.strip()+"\n"+entry+"\n"
    p = subprocess.Popen(["crontab","-"], stdin=subprocess.PIPE)
    p.communicate(new_tab.encode())
    if p.returncode == 0:
        T.ok(f"Cron job set: every {hours}h"); log.info(f"Cron installed: every {hours}h")
    else:
        T.err("crontab write failed.")

def remove_cron():
    if CRONTAB_OK:
        try:
            cron = CronTab(user=True)
            cron.remove_all(comment="ghostshift")
            cron.write()
            T.ok("Cron job removed."); return
        except Exception: pass
    try:
        existing = subprocess.check_output(["crontab","-l"],encoding="utf-8",errors="ignore")
        cleaned  = "\n".join(l for l in existing.splitlines() if "ghostshift" not in l)
        p = subprocess.Popen(["crontab","-"], stdin=subprocess.PIPE)
        p.communicate(cleaned.encode())
        T.ok("Cron job removed.")
    except Exception as e: T.err(f"Cron remove failed: {e}")

# ── HTML report ───────────────────────────────────────────────────
def generate_report() -> Path:
    ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = REPORT_DIR/f"ghostshift_{ts}.html"
    rows = ""
    for e in _session_log:
        colour = {"INFO":"#4caf50","WARN":"#ff9800","ERROR":"#f44336"}.get(e["lvl"],"#9e9e9e")
        rows  += (f'<tr><td style="color:#aaa">{e["ts"]}</td>'
                  f'<td style="color:{colour}">{e["lvl"]}</td>'
                  f'<td>{e["msg"]}</td></tr>\n')
    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">
<title>GhostShift Report {ts}</title>
<style>
body{{background:#0d1117;color:#c9d1d9;font-family:monospace;padding:2em}}
h1{{color:#58a6ff}} table{{border-collapse:collapse;width:100%}}
td,th{{padding:.4em .8em;border-bottom:1px solid #21262d;text-align:left}}
th{{color:#58a6ff}}
</style></head><body>
<h1>🔮 GhostShift Session Report</h1>
<p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
<table><tr><th>Time</th><th>Level</th><th>Message</th></tr>
{rows}
</table></body></html>"""
    path.write_text(html)
    return path

# ── Update check ──────────────────────────────────────────────────
def check_update():
    if not REQUESTS_OK: T.warn("requests not installed – cannot check for updates."); return
    T.step("Checking for updates...")
    try:
        r   = _req.get(CFG["github_raw"], timeout=8)
        m   = re.search(r'VERSION\s*=\s*"([^"]+)"', r.text)
        latest = m.group(1) if m else None
        if latest and latest != VERSION:
            T.warn(f"Update available: v{latest}  (you have v{VERSION})")
            T.info(f"Download: https://github.com/psvim/ghostshift")
        elif latest:
            T.ok(f"You have the latest version (v{VERSION}).")
        else:
            T.info("Could not parse remote version.")
    except Exception as e: T.warn(f"Update check failed: {e}")

# ── Shell completion ──────────────────────────────────────────────
_BASH_COMPLETION = """\
_ghostshift_completions() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  local opts="--mac-spoof --mac-revert --mac-revert-all --ip-rotate --ip-info
              --status --install-service --uninstall-service --setup-cron
              --remove-cron --set-doh --spoof-hostname --check-update
              --view-log --report --encrypt-backup --quiet --no-ip-renew
              --iface --interval --count --cron-hours --version --help"
  COMPREPLY=($(compgen -W "$opts" -- "$cur"))
}
complete -F _ghostshift_completions ghostshift
"""

def install_completion():
    dest = Path("/etc/bash_completion.d/ghostshift")
    try:
        dest.write_text(_BASH_COMPLETION)
        T.ok(f"Bash completion installed: {dest}")
        T.info("Reload shell or: source /etc/bash_completion.d/ghostshift")
    except PermissionError:
        # user-level fallback
        u = Path.home()/".local/share/bash-completion/completions/ghostshift"
        u.parent.mkdir(parents=True, exist_ok=True)
        u.write_text(_BASH_COMPLETION)
        T.ok(f"Bash completion installed (user): {u}")

# ── UI helpers ────────────────────────────────────────────────────
def clr(): os.system("cls" if IS_WIN else "clear")

def sep(ch="─", w=66):
    print(f"  {T.GRAY}{ch*w}{T.RESET}")

def sec(title: str):
    w=66; pad=(w-len(title)-2)//2
    print(f"\n  {T.MAGENTA}{'─'*pad} {title} {'─'*pad}{T.RESET}")

def prompt(msg: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    try:
        v = input(f"  {T.CYAN}?{T.RESET} {msg}{hint}: ").strip()
        return v or default
    except (KeyboardInterrupt, EOFError): print(); return default

def confirm(msg: str, default: bool = False) -> bool:
    ch = "Y/n" if default else "y/N"
    return prompt(f"{msg} ({ch})", "y" if default else "n").lower() in ("y","yes")

def pick_iface() -> str | None:
    if IS_WIN or IS_MAC: return None
    ifaces  = list_ifaces()
    primary = detect_primary()
    if not ifaces: T.err("No interfaces found."); return None
    if len(ifaces) == 1: return ifaces[0]
    sec("Select Interface")
    for i,iface in enumerate(ifaces,1):
        mac = get_mac(iface) or "??:??:??:??:??:??"
        mk  = f" {T.GREEN}← primary{T.RESET}" if iface==primary else ""
        print(f"    {T.CYAN}[{i}]{T.RESET} {iface:<14} {T.GRAY}{mac}{T.RESET}{mk}")
    try:    return ifaces[int(prompt("Number","1"))-1]
    except: return primary

# ── Menu actions ──────────────────────────────────────────────────
def do_mac_spoof(iface=None, quiet=False):
    if not quiet: sec("MAC Address Spoofing")
    if not iface: iface = pick_iface()
    if not iface and not IS_WIN: T.err("No interface."); return
    cur = get_mac(iface) if iface else "N/A"
    if not quiet:
        print(f"  Interface  : {T.CYAN}{iface or 'Windows default'}{T.RESET}")
        print(f"  Current MAC: {T.YELLOW}{cur}{T.RESET}")
        sep()
        style = prompt("[1] Realistic vendor OUI  [2] Random LAA","1")
    else: style="1"
    new = gen_mac(style!="2")
    if IS_LINUX or IS_TERMUX:   orig,chg = change_mac_linux(iface,new)
    elif IS_MAC:                 orig,chg = change_mac_macos(iface,new)
    elif IS_WIN:
        ok=change_mac_windows(new)
        if ok and not quiet: T.ok("MAC change sent.")
        return
    else: T.err("Unsupported OS."); return
    if chg:
        T.diff("MAC", orig, chg)
        if not quiet and confirm("Renew DHCP lease?",True):
            renew_ip(iface); time.sleep(2); print_ip_status("After")
    else: T.err("MAC change failed.")

def do_mac_revert(iface=None):
    sec("Revert MAC Address")
    if not iface: iface = pick_iface()
    if not iface: T.err("No interface."); return
    revert_mac(iface)
    if confirm("Renew DHCP lease?",True): renew_ip(iface)

def do_mac_revert_all():
    sec("Revert All MACs")
    revert_all_macs()

def do_ip_info():
    sec("IP Address Info")
    wait_internet(10)
    print_ip_status("Current")
    lat = ping_latency()
    T.info(f"Latency (8.8.8.8): {lat}")
    leak = check_ipv6_leak()
    if leak: T.warn(f"IPv6 leak: {leak}")
    else:    T.ok("No IPv6 leak detected.")
    sep()
    if tor_running():
        T.info("Tor running – exit IP:")
        ip = get_external_ip(use_tor=True)
        if ip:
            country = get_tor_exit_country(ip)
            print(f"  {'':12} Tor exit : {T.MAGENTA}{ip}{T.RESET}  {T.GRAY}{country}{T.RESET}")

def do_ip_rotate():
    sec("IP Rotation via Tor")
    try:
        interval = max(5, int(prompt("Interval (seconds)","30")))
        count    = int(prompt("Changes (0=infinite)","0"))
    except ValueError: T.err("Invalid input."); return
    ip_rotation_loop(interval, count)

def do_hostname():
    sec("Hostname Spoof")
    if not IS_LINUX and not IS_MAC: T.err("Linux/macOS only."); return
    spoof_hostname()

def do_doh():
    sec("DNS-over-HTTPS")
    iface = detect_primary()
    set_doh(iface)

def do_cron():
    sec("Cron Scheduler")
    if not IS_LINUX and not IS_MAC: T.err("Linux/macOS only."); return
    iface = pick_iface()
    if not iface: return
    a = prompt("[1] Set schedule  [2] Remove","1")
    if a=="1":
        try: hours=int(prompt("Rotate every N hours","6"))
        except ValueError: T.err("Invalid."); return
        setup_cron(hours, iface)
    elif a=="2": remove_cron()

def do_systemd():
    sec("systemd Boot Service")
    if not IS_LINUX: T.err("Linux only."); return
    iface = pick_iface()
    if not iface: return
    a = prompt("[1] Install  [2] Uninstall","1")
    if a=="1":   install_service(iface)
    elif a=="2": uninstall_service()

def do_log():
    sec("Activity Log")
    if not LOG_FILE.exists(): T.info("No log yet."); return
    lines = LOG_FILE.read_text().splitlines()
    for l in lines[-60:]:
        if "[ERROR]" in l: print(f"  {T.RED}{l}{T.RESET}")
        elif "[WARN]" in l: print(f"  {T.YELLOW}{l}{T.RESET}")
        else:               print(f"  {T.GRAY}{l}{T.RESET}")

def do_report():
    sec("HTML Report")
    p = generate_report()
    T.ok(f"Report saved: {p}")

def do_backup_view():
    sec("MAC Backup Store")
    bk = load_backup()
    entries = {k:v for k,v in bk.items() if k!="__sha256"}
    if not entries: T.info("No backups stored."); return
    ok = verify_backup(dict(bk))
    print(f"  Checksum: {T.GREEN+'valid' if ok else T.RED+'MISMATCH'}{T.RESET}")
    sep()
    for iface,mac in entries.items():
        print(f"  {T.CYAN}{iface:<16}{T.RESET} Original: {T.GREEN}{mac}{T.RESET}")

def do_encrypt_toggle():
    sec("Encrypted Backup")
    if not CRYPTO_OK:
        T.err("cryptography not installed. Run: pip install cryptography"); return
    current = CFG.get("encrypted_backup", False)
    T.info(f"Currently: {'enabled' if current else 'disabled'}")
    if confirm("Toggle encryption?"):
        CFG["encrypted_backup"] = not current
        save_cfg(CFG)
        T.ok(f"Encrypted backup: {'enabled' if CFG['encrypted_backup'] else 'disabled'}")

def do_status():
    sec("System Status")
    internet = check_internet()
    tor_up   = tor_running()
    iface    = detect_primary()
    mac      = get_mac(iface) if iface else "N/A"
    rows = [
        ("OS",          f"{SYSTEM} {platform.release()}"),
        ("Python",      sys.version.split()[0]),
        ("Termux",      str(IS_TERMUX)),
        ("Config dir",  str(CONFIG_DIR)),
        ("Internet",    (T.GREEN+"Connected"+T.RESET) if internet else (T.RED+"Offline"+T.RESET)),
        ("Tor",         (T.GREEN+"Running"+T.RESET)   if tor_up   else (T.YELLOW+"Stopped"+T.RESET)),
        ("requests",    (T.GREEN+"ok"+T.RESET)        if REQUESTS_OK else (T.RED+"missing"+T.RESET)),
        ("cryptography",(T.GREEN+"ok"+T.RESET)        if CRYPTO_OK   else (T.YELLOW+"optional"+T.RESET)),
        ("python-crontab",(T.GREEN+"ok"+T.RESET)      if CRONTAB_OK  else (T.YELLOW+"optional"+T.RESET)),
        ("Interface",   f"{iface}  MAC: {T.GREEN}{mac}{T.RESET}" if iface else "N/A"),
        ("Enc backup",  str(CFG.get("encrypted_backup",False))),
    ]
    for k,v in rows:
        print(f"  {T.GRAY}{k:<16}{T.RESET} {v}")
    sep()
    print_ip_status("Current")
    lat = ping_latency()
    T.info(f"Latency: {lat}")

def do_update():
    sec("Check for Updates")
    check_update()

def do_completion():
    sec("Shell Completion")
    install_completion()

# ── Interactive menu ──────────────────────────────────────────────
MENU = [
    # (label, description, fn)
    ("MAC Spoof",            "Randomise hardware MAC address",          do_mac_spoof),
    ("MAC Revert",           "Restore one interface from backup",       do_mac_revert),
    ("MAC Revert All",       "Restore all backed-up interfaces",        do_mac_revert_all),
    ("IP Info",              "IPs · latency · IPv6 leak check",         do_ip_info),
    ("IP Rotation (Tor)",    "Rotate external IP via Tor + watchdog",   do_ip_rotate),
    ("Hostname Spoof",       "Randomise system hostname",               do_hostname),
    ("DNS-over-HTTPS",       "Switch DNS to Cloudflare DoH",            do_doh),
    ("Cron Scheduler",       "Auto-rotate MAC every N hours",           do_cron),
    ("systemd Service",      "Auto-spoof MAC on every boot",            do_systemd),
    ("View Log",             "Tail last 60 entries",                    do_log),
    ("HTML Report",          "Generate session activity report",        do_report),
    ("MAC Backups",          "View stored original MACs",               do_backup_view),
    ("Encrypted Backup",     "Toggle AES-encrypted backup file",        do_encrypt_toggle),
    ("Status",               "Full system + connectivity overview",     do_status),
    ("Check for Updates",    "Compare version with GitHub",             do_update),
    ("Shell Completion",     "Install bash tab-completion",             do_completion),
    ("Exit",                 "Quit GhostShift",                         None),
]

def menu():
    while True:
        clr()
        print(BANNER); sep()
        print(f"  {T.BOLD}Main Menu{T.RESET}\n")
        # Two columns
        half = (len(MENU)+1)//2
        for i in range(half):
            left  = MENU[i]
            right = MENU[i+half] if i+half < len(MENU) else None
            li    = f"  {T.CYAN}[{i+1:2}]{T.RESET} {left[0]:<22} {T.GRAY}{left[1]:<36}{T.RESET}"
            if right:
                ri = f"  {T.CYAN}[{i+half+1:2}]{T.RESET} {right[0]:<22} {T.GRAY}{right[1]}{T.RESET}"
                print(f"{li}  {ri}")
            else:
                print(li)
        sep()
        ch = prompt("Select","14")
        try:
            idx = int(ch)-1
            assert 0 <= idx < len(MENU)
        except (ValueError, AssertionError):
            T.warn("Invalid choice."); time.sleep(1); continue
        _,_,fn = MENU[idx]
        if fn is None:
            print(f"\n  {T.GRAY}Stay invisible. — GhostShift v{VERSION}{T.RESET}\n")
            sys.exit(0)
        fn()
        if idx != 4:  # rotation has own pause
            try: input(f"\n  {T.GRAY}Press Enter to continue...{T.RESET}")
            except (KeyboardInterrupt, EOFError): pass

# ── CLI ───────────────────────────────────────────────────────────
def build_parser():
    p = argparse.ArgumentParser(
        prog="ghostshift",
        description=f"GhostShift v{VERSION} – Network Identity Management Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(f"""\
            Examples:
              ghostshift                              # interactive menu
              ghostshift --status
              ghostshift --mac-spoof --iface eth0
              ghostshift --mac-revert --iface wlan0
              ghostshift --mac-revert-all
              ghostshift --ip-rotate --interval 60 --count 10
              ghostshift --ip-rotate --quiet
              ghostshift --setup-cron --cron-hours 6 --iface eth0
              ghostshift --install-service --iface eth0
              ghostshift --set-doh
              ghostshift --spoof-hostname
              ghostshift --check-update
              ghostshift --report
              ghostshift --encrypt-backup
        """))
    p.add_argument("--mac-spoof",           action="store_true")
    p.add_argument("--mac-revert",          action="store_true")
    p.add_argument("--mac-revert-all",      action="store_true")
    p.add_argument("--ip-rotate",           action="store_true")
    p.add_argument("--ip-info",             action="store_true")
    p.add_argument("--status",              action="store_true")
    p.add_argument("--install-service",     action="store_true")
    p.add_argument("--uninstall-service",   action="store_true")
    p.add_argument("--setup-cron",          action="store_true")
    p.add_argument("--remove-cron",         action="store_true")
    p.add_argument("--set-doh",             action="store_true")
    p.add_argument("--spoof-hostname",      action="store_true")
    p.add_argument("--check-update",        action="store_true")
    p.add_argument("--view-log",            action="store_true")
    p.add_argument("--report",              action="store_true")
    p.add_argument("--encrypt-backup",      action="store_true")
    p.add_argument("--install-completion",  action="store_true")
    p.add_argument("--iface",               metavar="IFACE")
    p.add_argument("--interval",            type=int, default=30)
    p.add_argument("--count",               type=int, default=0)
    p.add_argument("--cron-hours",          type=int, default=6)
    p.add_argument("--no-ip-renew",         action="store_true")
    p.add_argument("--quiet",               action="store_true",
                                            help="Minimal output (for cron/scripts)")
    p.add_argument("--version",             action="version", version=f"GhostShift {VERSION}")
    return p

def run_cli(args):
    iface = args.iface or detect_primary()
    quiet = args.quiet

    if args.status:              do_status()
    elif args.mac_spoof:
        if IS_LINUX or IS_TERMUX: orig,new=change_mac_linux(iface,gen_mac())
        elif IS_MAC:              orig,new=change_mac_macos(iface,gen_mac())
        elif IS_WIN:              change_mac_windows(); return
        else: T.err("Unsupported OS."); return
        if new:
            T.diff("MAC", orig, new)
            if not args.no_ip_renew and not quiet: renew_ip(iface)
    elif args.mac_revert:
        revert_mac(iface)
        if not args.no_ip_renew: renew_ip(iface)
    elif args.mac_revert_all:    revert_all_macs()
    elif args.ip_rotate:         ip_rotation_loop(args.interval, args.count, quiet)
    elif args.ip_info:           do_ip_info()
    elif args.install_service:   install_service(iface)
    elif args.uninstall_service: uninstall_service()
    elif args.setup_cron:        setup_cron(args.cron_hours, iface)
    elif args.remove_cron:       remove_cron()
    elif args.set_doh:           set_doh(iface)
    elif args.spoof_hostname:    spoof_hostname()
    elif args.check_update:      check_update()
    elif args.view_log:          do_log()
    elif args.report:
        p=generate_report(); T.ok(f"Report: {p}")
    elif args.encrypt_backup:    do_encrypt_toggle()
    elif args.install_completion: install_completion()
    else:                        menu()

# ── Entry ─────────────────────────────────────────────────────────
def main():
    signal.signal(signal.SIGINT,
        lambda *_: (release_lock(),
                    print(f"\n  {T.YELLOW}Interrupted.{T.RESET}\n"),
                    sys.exit(0)))

    if not acquire_lock():
        print(f"  {T.RED}[✘]{T.RESET} Another GhostShift instance is running. Exiting.")
        sys.exit(1)

    try:
        args = build_parser().parse_args()
        has_flag = any([
            args.mac_spoof, args.mac_revert, args.mac_revert_all,
            args.ip_rotate, args.ip_info, args.status,
            args.install_service, args.uninstall_service,
            args.setup_cron, args.remove_cron, args.set_doh,
            args.spoof_hostname, args.check_update,
            args.view_log, args.report, args.encrypt_backup,
            args.install_completion,
        ])
        if has_flag:
            if not args.quiet: print(BANNER); sep()
            run_cli(args)
            if not args.quiet: sep()
        else:
            menu()
    finally:
        release_lock()

if __name__ == "__main__":
    main()
