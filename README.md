# GhostShift

```
  ██████╗ ██╗  ██╗ ██████╗ ███████╗████████╗███████╗██╗  ██╗██╗███████╗████████╗
 ██╔════╝ ██║  ██║██╔═══██╗██╔════╝╚══██╔══╝██╔════╝██║  ██║██║██╔════╝╚══██╔══╝
 ██║  ███╗███████║██║   ██║███████╗   ██║   ███████╗███████║██║█████╗     ██║
 ██║   ██║██╔══██║██║   ██║╚════██║   ██║   ╚════██║██╔══██║██║██╔══╝     ██║
 ╚██████╔╝██║  ██║╚██████╔╝███████║   ██║   ███████║██║  ██║██║██║        ██║
  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝╚═╝        ╚═╝
```

**Network Identity Management Toolkit · v2.0**  
Author: Vineet Pratap Singh · vops@tuta.io · [github.com/psvim](https://github.com/psvim)  
License: MIT

---

## What's New in v2.0

| Feature | v1.0 | v2.0 |
|---|---|---|
| MAC Spoofing | ✅ | ✅ |
| MAC Revert All | ❌ | ✅ |
| Tor IP Rotation | ✅ | ✅ + watchdog + country |
| Tor Connectivity Verify | ❌ | ✅ check.torproject.org |
| IPv6 Leak Detection | ❌ | ✅ |
| Bogon / datacenter IP filter | ❌ | ✅ |
| DNS-over-HTTPS (Cloudflare) | ❌ | ✅ systemd-resolved |
| Hostname Spoof | ❌ | ✅ |
| Encrypted Backup (Fernet) | ❌ | ✅ optional |
| Cron Scheduler | ❌ | ✅ |
| systemd Boot Service | ✅ | ✅ + quiet flag |
| HTML Session Report | ❌ | ✅ |
| Update Checker | ❌ | ✅ |
| Bash Shell Completion | ❌ | ✅ |
| Instance Lock (fcntl) | ❌ | ✅ |
| Retry logic + exponential backoff | ❌ | ✅ |
| Two-column menu | ❌ | ✅ |

---

## Features

| Feature | Linux | macOS | Windows | Termux |
|---|---|---|---|---|
| MAC Spoofing | ✅ root | ✅ sudo | ✅ Admin* | ✅ root |
| MAC Revert / Revert All | ✅ | ✅ | ⚠️ manual | ✅ |
| IP Info + IPv6 leak check | ✅ | ✅ | ✅ | ✅ |
| Tor IP Rotation + watchdog | ✅ | ✅ | ⚠️ manual Tor | ✅ |
| DNS-over-HTTPS | ✅ | ❌ | ❌ | ❌ |
| Hostname Spoof | ✅ | ✅ | ❌ | ✅ |
| Encrypted Backup | ✅ | ✅ | ✅ | ✅ |
| Cron Scheduler | ✅ | ✅ | ❌ | ❌ |
| systemd Boot Service | ✅ | ❌ | ❌ | ❌ |
| HTML Report | ✅ | ✅ | ✅ | ✅ |

\* Windows MAC change depends on NIC driver support.

---

## Requirements

```
Python >= 3.10
requests          # pip install requests          (IP lookup, Tor)
cryptography      # pip install cryptography      (encrypted backup, optional)
python-crontab    # pip install python-crontab    (cron scheduler, optional)
tor               # apt install tor / brew install tor / pkg install tor
```

---

## Install

### Quick (Linux / macOS)
```bash
sudo bash install.sh
```

### pip (any platform)
```bash
pip install requests cryptography
sudo python3 ghostshift.py
```

### Termux
```bash
pkg install python tor
pip install requests cryptography
python ghostshift.py
```

---

## Usage

### Interactive menu
```bash
sudo ghostshift
```

### CLI flags
```
ghostshift --status                            # system + connectivity overview
ghostshift --mac-spoof                         # randomise MAC (auto-detect iface)
ghostshift --mac-spoof --iface eth0            # randomise MAC on specific iface
ghostshift --mac-revert --iface wlan0          # restore original MAC
ghostshift --mac-revert-all                    # restore all backed-up MACs
ghostshift --ip-info                           # IPs + latency + IPv6 leak check
ghostshift --ip-rotate --interval 30           # rotate Tor IP every 30 s (infinite)
ghostshift --ip-rotate --interval 60 --count 5 # rotate 5 times then stop
ghostshift --ip-rotate --quiet                 # silent (for scripts/cron)
ghostshift --set-doh                           # configure Cloudflare DoH
ghostshift --spoof-hostname                    # randomise system hostname
ghostshift --setup-cron --cron-hours 6 --iface eth0   # auto-rotate MAC every 6h
ghostshift --remove-cron                       # remove cron job
ghostshift --install-service --iface eth0      # install systemd boot service
ghostshift --uninstall-service                 # remove systemd service
ghostshift --view-log                          # tail last 60 log entries
ghostshift --report                            # generate HTML session report
ghostshift --encrypt-backup                    # toggle AES-encrypted backup
ghostshift --check-update                      # compare version with GitHub
ghostshift --install-completion                # install bash tab-completion
ghostshift --no-ip-renew                       # skip DHCP renew after MAC change
ghostshift --version
```

---

## Data & Storage

| Path | Purpose |
|---|---|
| `~/.ghostshift/mac_backup.json` | Original MACs, plain (SHA-256 verified) |
| `~/.ghostshift/mac_backup.enc`  | Original MACs, AES-encrypted (optional) |
| `~/.ghostshift/backup.key`      | Fernet key for encrypted backup |
| `~/.ghostshift/ghostshift.log`  | Activity log |
| `~/.ghostshift/ghostshift.lock` | Instance lock file |
| `~/.ghostshift/config.json`     | User-overridable settings |
| `~/.ghostshift/reports/`        | HTML session reports |

---

## Encrypted Backup

```bash
# enable
sudo ghostshift --encrypt-backup

# or via menu → option 13
```

Requires `pip install cryptography`. Uses Fernet (AES-128-CBC + HMAC-SHA256).  
Key stored at `~/.ghostshift/backup.key` (mode 0600).

---

## How Tor IP Rotation Works

GhostShift uses the **Tor network** — a public, volunteer-run anonymity network.  
Each `SIGHUP` (`reload`) causes Tor to build a new circuit → new exit IP.  
v2.0 adds: exit country display, `check.torproject.org` verification, IPv6 leak check,
and a background watchdog thread that auto-restarts Tor if it dies.

Install Tor: `apt install tor` / `brew install tor` / `pkg install tor`

---

## systemd Boot Service (Linux)

```bash
sudo ghostshift --install-service --iface eth0
# verify
systemctl status ghostshift
# remove
sudo ghostshift --uninstall-service
```

---

## Cron Auto-Rotate (Linux / macOS)

```bash
# rotate MAC every 6 hours
sudo ghostshift --setup-cron --cron-hours 6 --iface eth0
# remove
sudo ghostshift --remove-cron
```

---

## DNS-over-HTTPS (Linux)

```bash
sudo ghostshift --set-doh
```

Configures `systemd-resolved` to use Cloudflare `1.1.1.1` / `1.0.0.1` with `DNSOverTLS=yes`.

---

## Configuration (`~/.ghostshift/config.json`)

```json
{
  "ip_check_urls": ["https://api.ipify.org", "..."],
  "tor_socks": "socks5://127.0.0.1:9050",
  "connectivity_hosts": ["8.8.8.8", "1.1.1.1"],
  "connectivity_timeout": 3,
  "doh_url": "https://cloudflare-dns.com/dns-query",
  "encrypted_backup": false,
  "github_raw": "https://raw.githubusercontent.com/psvim/ghostshift/main/ghostshift.py"
}
```

---

## Legal

MIT License — personal use only.  
Use only on networks and devices you own or have explicit permission to test.  
Respect your local laws.
