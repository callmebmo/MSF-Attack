# VulnHub Attack & Report Script v3

An end-to-end attack workflow for an **authorized** VulnHub-style VM. It takes
you from "I don't even know the IP" to a shell: discover the target, scan it,
enumerate every service (heavy on web), identify vulnerabilities, stage
exploits, and hand you ready-to-paste reverse shells. Everything is collected
into an HTML report plus a `shells.txt`.

Built for a timed lab (e.g. 4 hours to own a VulnHub box). The philosophy: the
script automates all the recon and typing so your time goes to the thinking.

> **Authorized use only.** Run this only against machines you own or have
> written permission to test (your class lab, your own VulnHub VM). It asks for
> a `YES` confirmation before attacking.

## What it does, honestly

- **Fully automated:** host discovery, full-port scanning, service/version
  detection, CVE lookup (vulners), web fingerprinting + quick path checks (pure
  stdlib, no tools needed), `searchsploit` on every version, SMB/FTP enum, msf
  resource-script staging, and reverse-shell payload generation.
- **Assisted (it gives you the exact command):** directory brute-forcing,
  nikto, whatweb, sqlmap, Metasploit runs, and the final exploitation step.

The one thing no tool can fully automate is **exploiting a novel web app** (the
usual way into a VulnHub box) - that's creative work. The script front-loads all
the recon, points at the likely path, and gives you prefilled commands and
shells so you spend your time on the exploit, not the setup.

## The phases

| Phase | What happens |
|-------|--------------|
| **0 Discover** | Finds the VM on your subnet (`arp-scan`/`netdiscover`/`nmap -sn`). `--discover` runs the sweep and lists candidate IPs. |
| **1 Scan** | Two-stage: full-port sweep (`nmap -p-`), then `-sV -sC` + NSE + `vulners` CVE lookup on the open ports. |
| **2 Enumerate** | Per-service recon. Web: title/server/CMS fingerprint, quick checks of ~25 common paths, dir brute, nikto, whatweb. Plus `searchsploit` on every detected version, and SMB/FTP enum. |
| **3 Exploit** | Matches findings to the catalog (`vuln_db.json`), really exploits SMB null sessions, and writes a preconfigured `exploit.rc` for Metasploit. |
| **4 Access** | Generates `shells.txt`: reverse shells (bash, nc, python, php, perl, ruby, powershell) prefilled with your LHOST/LPORT, a listener command, shell-stabilization, and post-access priv-esc + flag-hunting commands. |

## Quick start (Fedora)

```bash
# 1. Install the tools (only nmap is strictly required; the rest add depth)
sudo dnf install -y nmap nmap-ncat samba-client curl wget python3 \
                    hydra john hashcat sqlmap nikto

# gobuster / ffuf / searchsploit / whatweb / enum4linux aren't in Fedora's
# repos. Install via go, or just run the commands the report prints on a box
# that has them. (gobuster and ffuf are Go programs, not pip packages.)
sudo dnf install -y golang
go install github.com/OJ/gobuster/v3@latest    # adds ~/go/bin to PATH
go install github.com/ffuf/ffuf/v2@latest
export PATH="$PATH:$HOME/go/bin"               # add to ~/.bashrc to keep it
git clone https://gitlab.com/exploit-database/exploitdb /opt/exploitdb \
  && sudo ln -sf /opt/exploitdb/searchsploit /usr/local/bin/searchsploit

# A wordlist for directory brute-forcing:
sudo dnf install -y seclists 2>/dev/null || \
  git clone https://github.com/danielmiessler/SecLists /usr/share/seclists

# 2. Attack (Python 3 ships on Fedora)
cd MSF-Attack
python3 msf_attack.py --discover          # find the VM's IP
python3 msf_attack.py <TARGET_IP>         # full workflow
```

If a tool isn't installed, that step is **skipped and printed as a command** -
the script still works with just nmap + Python, which covers most of the recon.

## Usage

```bash
python3 msf_attack.py [target] [options]
```

### Options

| Option | Role |
|--------|------|
| `--discover` | Ping-sweep your subnet to find the VM, then continue if a target is given |
| `--lhost <ip>` | Your IP for reverse shells (default: auto-detect) |
| `--lport <n>` | Your listener port for reverse shells (default: 4444) |
| `--ports <spec>` | Skip the full-port sweep and scan these (e.g. `80,443` or `1-65535`) |
| `--wordlist <f>` | Wordlist for directory brute-forcing |
| `--db <file>` | Vulnerability catalog (default: `vuln_db.json`) |
| `--no-cve` | Skip the vulners CVE lookup (offline / faster) |
| `--no-web` | Skip heavy web tools (gobuster/nikto); keep the stdlib web recon |
| `--scan-only` | Stop after scan + enumeration |
| `--connect` | After everything, open the connection menu |
| `--auto` | Auto-connect to the first catalog foothold that works |
| `--load <dir>` | Reload a previous run's `findings.json` and jump to connect |
| `--timeout <s>` | Per-command timeout (default: 300) |
| `--yes` | Skip the `YES` confirmation |
| `--dry-run` | Print every command without executing |

## A full run in class

```bash
# 1. Find the box
python3 msf_attack.py --discover
#   -> lists hosts that are up; the VM is the one that isn't you or the gateway

# 2. Hit it (two-stage scan + full enumeration + staging + shells)
python3 msf_attack.py 192.168.56.120 --lhost 192.168.56.1
xdg-open report.html

# 3. Work the findings in the report:
#    - public exploits?  searchsploit lines are right there
#    - a web CMS/login?   the report names it + gives the sqlmap/whatweb command
#    - SMB/FTP open?      shares / anon access already enumerated

# 4. When you find an RCE / upload / sqlmap shell:
nc -lvnp 4444                              # listener (from shells.txt)
#    paste a reverse shell from lab-*/shells.txt into the target

# 5. Once you have a shell, stabilise it and hunt the flag (commands in the
#    report's "Post-access" section): sudo -l, SUID, find / -iname '*flag*'
```

For the eFront box you practiced on (VulnUni), Phase 2 fingerprints eFront from
the HTTP title, flags the login form, and hands you the `searchsploit efront`
and `sqlmap` commands - the SQLi-to-admin-to-upload path.

## Output

Each run creates `./lab-YYYYMMDD-HHMMSS/`:

- `report.html` - services, findings (severity-ranked), full enumeration log,
  reverse shells, and post-access commands
- `shells.txt` - reverse shells + listener + stabilization, prefilled
- `findings.json` - structured data (reloadable with `--load`)
- `nmap.xml`, `nmap-ports.xml` - raw nmap output
- `exploit.rc` - `msfconsole -q -r exploit.rc`

The report is also written to `--out` (default `report.html`) in the project root.

## Design - a generic engine + a swappable catalog

`msf_attack.py` carries no vulnerability signatures of its own. Known-service
exploits live in `vuln_db.json` (port → match regex → action/module/client);
generic vulnerability identification comes from `vulners` (CVEs) and
`searchsploit` (public exploits), which work on **any** target, not just the
catalog. Point `--db other.json` at a different catalog to retarget it.

### Catalog schema (`vuln_db.json`)

```jsonc
"445": {
  "service": "Samba",
  "versions": ["Samba smbd 3.0.20"],
  "findings": [
    {
      "name": "Samba usermap_script Command Execution",
      "match": "samba\\s*3\\.0\\.2\\d",   // regex vs the live nmap banner
      "severity": "High",                  // High | Medium | Low | Info
      "action": "msf",                     // msf | smb | connect | note
      "module": "exploit/multi/samba/usermap_script",
      "payload": "cmd/unix/bind_perl",
      "opts": {},
      "command": "..."
    }
  ]
}
```

`action: connect` entries add a `client` argv template (e.g.
`["mysql","-h","{target}","-u","root"]`); placeholders `{target}`, `{lhost}`,
`{port}`, `{user}` are filled at runtime.

## Files

- `msf_attack.py` - the workflow engine (phases 0–4)
- `vuln_db.json` - known-service exploit catalog
- `run_attack.sh` / `run_attack.bat` - convenience launchers
