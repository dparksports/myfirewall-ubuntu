<p align="center">
  <img src="./corporate_infographics.png" alt="Gort Firewall Enterprise Architecture" width="850">
</p>

# 🤖 GORT: Autonomous Linux Endpoint Firewall, Zero-Trust Sentinel & AI Copilot

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Platform: Linux](https://img.shields.io/badge/Platform-Linux%20(ProcFS%20%2B%20Netfilter)-orange.svg)]()
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-green.svg)]()
[![UI: Textual TUI](https://img.shields.io/badge/UI-Textual%20(Modular%20TUI)-cyan.svg)]()
[![Zero-Trust: Embedded Engine](https://img.shields.io/badge/Security-Zero--Trust%20Monitor-brightgreen.svg)]()
[![Autonomous Defense: Active Sentinel](https://img.shields.io/badge/Defense-Autonomous%20Sentinel%20%26%20Bad%20USB-red.svg)]()
[![AI: Gemini & Antigravity SDK](https://img.shields.io/badge/AI-Google%20Gemini%20%2B%20Antigravity%20SDK-purple.svg)]()

> **Gort** is an autonomous, non-rolling terminal network inspector, Zero-Trust security monitor, Bad USB threat sentinel, and kernel-level Netfilter packet filtering engine for Linux workstations, servers, and cloud endpoints. Built with modern Python, Textual, and Google Gemini AI (via the optional `google.antigravity` SDK with a REST-API fallback). Status: a working terminal app under active development — the repo also contains development and debugging artifacts (crash logs, scratch scripts) alongside the product code.

Gort combines low-level Linux Kernel socket telemetry with a **Zero-Trust scoring engine (0-100)**, an **Autonomous Sentinel** for neutralizing reverse shells and Bad USB hardware injectors without false positives, and an embedded **Google Gemini AI Copilot** that translates complex network telemetry into plain English.

---

## ⚡ Quick Start (One-Command Launch)

Use the universal launcher script [run.sh](run.sh) (or `./gort.sh`) to automatically configure dependencies and launch the dashboard:

```bash
# 1. Clone the repository
git clone https://github.com/dparksports/myfirewall-ubuntu.git
cd myfirewall-ubuntu

# 2. Launch in Active Security Mode (Netfilter Kernel Blocking + AI + Autonomous Sentinel)
sudo ./run.sh

# 3. Or launch in Monitor-Only Safe Mode (No root required)
./run.sh --mock
```

---

## ✨ Key Capabilities

| Feature | Description |
|---|---|
| **🛡️ Autonomous Sentinel & Bad USB Defense** | Automatically detects reverse shells (`bash -i /dev/tcp`), Bad USB keystroke injection gadgets, and dropper beacons. Neutralizes threats via graduated **`SIGSTOP` freeze** or **`SIGKILL` + Netfilter drop**. |
| **↩️ 1-Click Incident Rollback (`U`)** | Instant, zero-friction restoration modal: sends `SIGCONT` to unfreeze processes, lifts temporary firewall drops, and records user overrides. |
| **🛡️ Zero-Trust Security Monitor** | Continuously verifies every connection with a dynamic **Trust Score (0-100)**, Micro-segmentation Zones (1-5), and heuristic anomaly detectors. |
| **🤖 Gemini AI Security Advisor** | Press **`E`** to receive an instant, plain-English breakdown of any connection powered by **Google Gemini** (via the `google.antigravity` SDK when installed, otherwise the Gemini REST API; falls back to offline heuristics without a key). |
| **💬 Interactive "Ask Gort" Copilot** | Press **`A`** or **`Space`** to ask the embedded AI copilot questions in natural language: *"Is my connection secure?"*, *"Why is Chrome connecting to this IP?"*, *"Will blocking this break my app?"*. |
| **🖥️ Non-Rolling Modular Textual TUI** | Built with **Textual**. Employs alternate screen buffers with full keyboard (`↑`/`↓`, `PgUp`/`PgDn`) and mouse scrolling. Pure modular design (`ui_modals.py`, `ui_helpers.py`, `myfirewall2.py`). |
| **🔎 Deep Process Inspector** | Correlates sockets with process PIDs, full command-line arguments, binary paths, system UID/username, socket inodes, and bidirectional byte/packet rates. |
| **⏱️ 10s Transient Connection Memory** | Retains short-lived tracking beacons and microsecond network bursts on screen for 10 seconds so ephemeral threats cannot hide. |
| **🧱 One-Touch Netfilter Drop** | Press **`B`** to immediately drop an IP with kernel-level `iptables` rules in both `INPUT` and `OUTPUT` chains. |
| **🙈 Process & IP Ignore Rules** | Press **`I`** to hide noisy trusted applications (e.g., Chrome, Discord) or entire subnet CIDRs. |
| **🔍 Instant Live Filter** | Press **`/`** to filter the live stream by process name, remote IP, port, protocol, or hostname in real time. |

---

## ⌨️ Interactive Keyboard Controls

| Shortcut | Action | Description |
|---|---|---|
| **`↑` / `↓` / `Mouse`** | **Navigate / Scroll** | Move cursor through the live connection table. |
| **`PgUp` / `PgDn`** | **Page Scroll** | Fast scroll through dozens of connections without viewport rolling. |
| **`E`** | **Explain with AI** | Opens modal with plain-English safety analysis via Google Gemini. |
| **`A` / `Space`** | **Ask Gort Copilot** | Opens interactive natural language AI security assistant dialog. |
| **`L`** | **Google Login** | Opens a sign-in dialog: launches Google AI Studio in your browser and stores the Gemini API key you paste (it also reuses an existing Gemini CLI session at `~/.gemini/auth.json` when present). |
| **`U`** | **Unfreeze / Rollback** | Opens 1-click incident rollback dialog to restore paused processes & lift drops. |
| **`B`** | **Block / Unblock IP** | Opens modal pre-populated with highlighted IP to toggle kernel drop. |
| **`I`** | **Ignore Process / IP** | Opens modal to hide trusted applications from the feed. |
| **`/`** | **Search & Filter** | Focuses the live search bar for multi-field filtering. |
| **`Esc`** | **Clear Filter / Focus** | Clears the active filter query and returns focus to the table. |
| **`1` – `7`** | **Switch Tabs** | `1` All \| `2` Outbound \| `3` Inbound \| `4` Zero-Trust \| `5` Auto-Defense \| `6` Blocked \| `7` Ignored |
| **`R`** | **Reload Config** | Reloads saved firewall rules and ignore policies from disk. |
| **`H` / `?`** | **Help Dialog** | Opens interactive keyboard shortcuts guide. |
| **`Q` / `Ctrl+C`** | **Quit** | Gracefully terminates background monitors and flushes audit logs. |

---

## 🛡️ Graduated Autonomous Action Ladder

```
┌────────────────────────────────────────────────────────────────────────────┐
│                      GRADUATED ACTION LADDER                               │
├─────────┬──────────────────────┬───────────────────────────────────────────┤
│ TIER 0  │ Confidence < 60%     │ Silent observation & audit log recording  │
├─────────┼──────────────────────┼───────────────────────────────────────────┤
│ TIER 1  │ Confidence 60% – 79% │ Soft alert & bandwidth micro-throttling   │
├─────────┼──────────────────────┼───────────────────────────────────────────┤
│ TIER 2  │ Confidence 80% – 94% │ Non-destructive SIGSTOP freeze + 15m TTL  │
├─────────┼──────────────────────┼───────────────────────────────────────────┤
│ TIER 3  │ Confidence >= 95%    │ SIGKILL + Permanent Netfilter Kernel Drop │
└─────────┴──────────────────────┴───────────────────────────────────────────┘
```

For complete technical specifications, read [BAD_USB_AND_AUTONOMOUS_DEFENSE.md](BAD_USB_AND_AUTONOMOUS_DEFENSE.md) and [AUTONOMOUS_DEFENSE_PLAN.md](AUTONOMOUS_DEFENSE_PLAN.md).

---

## 🔒 Privacy & Network

Gort makes two kinds of outbound calls, and everything else runs locally:

- **IP geolocation lookups (on by default).** For every non-private remote IP in the live table, a background worker queries `http://ip-api.com/json/<ip>` (rate-limited to one request every 1.5 s) to display the destination country. This means the remote addresses of connections you observe are sent to ip-api.com — over plain HTTP. Local/private IPs are never looked up. There is currently no flag to disable this.
- **Google Gemini AI (opt-in, needs a key).** The AI features (`E`, `A`/`Space`) send your question plus connection details (IP, port, hostname, process name, geo) to Google's Gemini API. Without a Gemini API key or an existing Gemini CLI session, the advisor falls back to offline heuristics and nothing leaves your machine.

---

## ⚠️ Known Limitations

Documented in [security-issues.md](security-issues.md):

- **TCP-only monitoring.** The `/proc/net/tcp` parser cannot see UDP, ICMP, or raw-socket traffic.
- **2-second polling window.** TCP connections shorter than the poll interval can escape detection entirely.
- **Established-only.** Only connections in the TCP `ESTABLISHED` state are shown, so SYN scans and incomplete handshakes go unnoticed.
- **Host namespace only.** Connections inside other network namespaces (Docker, LXD, `ip netns`) are invisible.

The autonomous Sentinel acts on real processes when running as root — read the action ladder above before enabling security mode on a production machine.

---

## 🚀 Launcher Script Options

The [run.sh](run.sh) script handles virtual environment detection, dependencies, and execution modes:

```text
Usage: ./run.sh [OPTIONS]

Options:
  -s, --security     Run in active firewall mode with root (sudo required)
  -m, --mock         Run in safe/monitor-only mode (no root required)
  -l, --login        Sign in with your Google account via browser (no API key needed)
  -i, --install      Install/update all required dependencies in venv
  -t, --test         Run automated unit test suite (including Zero-Trust & Sentinel)
  -h, --help         Display help message and exit
```

---

## 🧪 Automated Testing

Execute the automated test suite (7 test modules):

```bash
./run.sh --test
```

---

## 📂 Repository Structure

```text
myfirewall-ubuntu/
├── run.sh                          # Universal launcher & environment manager
├── gort.sh                         # Gort execution entrypoint alias
├── myfirewall2.py                  # Main Textual TUI frontend controller
├── ui_modals.py                    # Interactive modal screens (Block, Ignore, AI, Copilot, Rollback, Login, Help)
├── ui_helpers.py                   # UI formatting & string presentation utilities
├── auth_manager.py                 # Gemini API key / Google account session manager
├── autonomous_sentinel.py          # Autonomous Intrusion Detector, Bad USB & Rollback Engine
├── zero_trust_engine.py            # Zero-Trust scoring, micro-segmentation & anomaly heuristics
├── ai_advisor.py                   # Google Gemini advisor (Antigravity SDK + REST fallback)
├── myfirewall_core.py              # Core caching, worker threads, geolocation & state engine
├── network_monitor.py              # /proc/net/tcp socket parser
├── conntrack_monitor.py            # /proc/net/nf_conntrack event monitor
├── ebpf_monitor.py                 # Experimental eBPF-based connection monitor
├── process_resolver.py             # /proc/<PID>/fd socket-to-process mapper
├── firewall_manager.py             # Netfilter iptables packet drop manager
├── inspect_outgoing.py             # Standalone outgoing-traffic inspection utility
├── requirements.txt                # Python dependencies (rich, requests, getkey, psutil, textual)
├── BAD_USB_AND_AUTONOMOUS_DEFENSE.md # Complete manual on Bad USB defense & Sentinel operations
├── AUTONOMOUS_DEFENSE_PLAN.md      # Autonomous defense architecture & FP mitigation blueprint
├── IMPLEMENTATION_PLAN.md          # UI and core decoupling refactoring specification
├── DOCUMENTATION.md                # Full technical architecture and operational manual
├── security-issues.md              # Threat-model analysis of the monitoring approach
├── README.md                       # Comprehensive project overview
├── test_auth_manager.py            # Google OAuth & credentials unit tests
├── test_autonomous_sentinel.py     # Sentinel & 1-click rollback unit tests
├── test_zero_trust.py              # Zero-Trust engine & AI advisor unit tests
├── test_network_monitor.py         # Socket parser unit tests
├── test_firewall_manager.py        # Netfilter rule unit tests
├── test_connection_history.py      # Audit logger unit tests
└── test_event_monitors.py          # Event queues unit tests
```

The repository also carries development and debugging artifacts that are not part of the app: ad-hoc UI sizing scripts (`test_resize.py`, `test_rich.py`, `test_table_height*.py`, `test_term_size.py`, `run_test*.sh`), a `scratch.py` playground, infographic generators (`generate_infographics.py`, `generate_linkedin_infographic.py`), and captured logs (`crash*.log`, `output.log`, `run_output.log`, `pkexec_output.log`, `test_output.log`, `error.txt`, `abs_crash.log`, `real_crash.log`, `myfirewall.sh`).

---

Copyright © 2026 Dan Park.
Released under the [Apache License 2.0](LICENSE).
Made with ❤️ in California.
