<div align="center">

<img src="assets/logo.png" alt="VirtualAP for Windows Logo" width="140" />

# VirtualAP for Windows

**Turn your Windows 10/11 PC into a programmable Wi-Fi router — built in Rust with WinDivert.**

Custom Static Gateways · VPN Sharing with Kill-Switch · Built-in DHCP & DNS · TTL Fix · Live MAC Filtering · Modern GUI & CLI

[![Windows 10/11 x64](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6?style=for-the-badge&logo=windows)](https://github.com/abdullah14120/virtualap-win/releases)
[![Rust](https://img.shields.io/badge/Engine-Rust-orange?style=for-the-badge&logo=rust)](https://www.rust-lang.org/)
[![Tauri v2](https://img.shields.io/badge/GUI-Tauri%20v2-24C8D8?style=for-the-badge&logo=tauri)](https://tauri.app/)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-34d399?style=for-the-badge)](LICENSE)
[![GitHub Stars](https://img.shields.io/github/stars/abdullah14120/virtualap-win?style=for-the-badge&color=fbbf24)](https://github.com/abdullah14120/virtualap-win/stargazers)

[Features](#-features) • [Why VirtualAP?](#-why-virtualap-for-windows) • [Quick Start](#-quick-start) • [CLI Reference](#-cli-reference) • [Architecture](#-architecture) • [Build from Source](#-build-from-source)

</div>

---

## ⚡ Why VirtualAP for Windows?

Windows' built-in Mobile Hotspot (ICS) locks you to `192.168.137.1`, breaks with WireGuard/VPN tunnels, and offers zero control over DNS, TTL, or connected devices. Meanwhile, Windows `WinNAT` allows only **one** instance system-wide—constantly clashing with **WSL2, Docker, and Hyper-V**.

**VirtualAP for Windows** bypasses both ICS and WinNAT completely. It drives the Wi-Fi Direct SoftAP directly via WinRT, assigns your own static `/24` gateway via Win32 `IpHelper`, runs a native Rust DHCPv4/DNS stack, and handles high-speed SNAT/DNAT packet translation through **WinDivert 2.2**.

| Capability | Windows Mobile Hotspot (ICS) | Windows `WinNAT` | **VirtualAP for Windows** |
| :--- | :---: | :---: | :---: |
| **Custom Static Gateway** (e.g. `10.77.0.1/24`) | ❌ Locked to `192.168.137.1` | ⚠️ Manual PowerShell | ✅ Instant + Subnet collision check |
| **Works alongside WSL2 / Docker / Hyper-V** | ✅ | ❌ Single-instance limit | ✅ 100% Independent |
| **VPN Sharing (WireGuard / OpenVPN / WinTun)** | ❌ Unreliable | ❌ No policy routing | ✅ Native + Auto TCP MSS Clamping |
| **Strict Upstream Kill-Switch (`-o`)** | ❌ | ❌ | ✅ Zero traffic/DNS leaks |
| **Live Upstream Failover** | ⚠️ Drops hotspot | ❌ | ✅ Seamless hot-switching |
| **TTL Normalization (`TTL=64`)** | ❌ | ❌ | ✅ Built-in via WinDivert |
| **Live MAC Blocklist & Allow-Only Mode** | ❌ | ❌ | ✅ Enforced at DHCP + Packet layers |
| **Clean Rollback on Exit** | ⚠️ Leaves stale ICS state | ⚠️ Manual cleanup | ✅ Automatic RAII teardown |

---

## ✨ Features

* **🌐 Custom Static Gateway & Subnet Protection** — Pick any valid IPv4 `/24` gateway (`10.77.0.1`, `192.168.42.1`, etc.). Automatically detects subnet collisions against active host and VPN adapters before starting.
* **🛡️ True VPN Sharing & Kill-Switch** — Share any active adapter (`Ethernet`, `Wi-Fi`, `WireGuard`, `OpenVPN`). Use `-o auto` for automatic route following, or pin specific interfaces (`-o WireGuard`) to drop client traffic and DNS queries instantly if the VPN disconnects.
* **⚡ Automatic TCP MSS Clamping** — Reads the real upstream interface MTU (e.g., `1420` on WireGuard) and clamps TCP `SYN`/`SYN-ACK` MSS on the fly so websites never stall over VPN tunnels.
* **🕵️ TTL Fix (`-T 1`)** — Rewrites outgoing client IPv4 TTL to `64` directly inside the WinDivert forwarding loop with hardware-grade checksum recalculation.
* **📡 Embedded DHCPv4 & DNS Forwarder** — Full RFC 2131 DHCPv4 server isolated exclusively to the virtual AP interface via `WSARecvMsg`/`WSASendMsg` (`IP_PKTINFO`), paired with an async Tokio DNS forwarder bound to your active upstream IP.
* **🚫 Real-Time Access Control** — Block devices, maintain persistent `blocklist` / `allowlist` files, or enable strict `allow-only` mode. Blocked clients are evicted immediately from active NAT sessions without restarting the hotspot.
* **🖥️ Sleek Desktop GUI (Tauri v2) + Scriptable CLI** —
  * Auto-elevates via embedded UAC manifest (no manual Admin terminal needed).
  * Bilingual **English & Arabic (RTL)** interface with live status, device management, console logs, and offline **Wi-Fi QR Code** generation.
  * Decoupled background daemon over **Windows Named Pipe IPC** (`\\.\pipe\VirtualAP-IPC`): close the GUI anytime while your hotspot keeps running seamlessly.

---

## 🚀 Quick Start

### Requirements
* **Windows 10 / 11 (x64)**
* A Wi-Fi adapter supporting **Wi-Fi Direct SoftAP** (Hosted Network / Autonomous Group Owner)
* **Windows Mobile Hotspot** turned **OFF** in Windows Settings (prevents `ResourceInUse` conflicts)

### Option 1: Portable Release (Recommended)
1. Download the latest `VirtualAP-Windows-x64-*.zip` from the [**Releases**](https://github.com/abdullah14120/virtualap-win/releases) page.
2. Extract all files into a single folder (`virtualap-gui.exe`, `virtualap.exe`, `WinDivert.dll`, `WinDivert64.sys` must stay together).
3. Double-click **`virtualap-gui.exe`** — approve the Administrator prompt, configure your SSID, password, custom gateway, and upstream adapter, then click **Start Access Point**.

### Option 2: PowerShell CLI (Administrator)
```powershell
# 1. List available internet & VPN adapters
.\virtualap.exe interfaces

# 2. Start a router with custom gateway 10.77.0.1, TTL fix, and WireGuard Kill-Switch
.\virtualap.exe start -s "MyRouter" -p "StrongPass123" -g 10.77.0.1 -o "WireGuard" -T 1 --save

# 3. Inspect live status & connected devices
.\virtualap.exe status
.\virtualap.exe clients

# 4. Block a device immediately (evicts active NAT sessions)
.\virtualap.exe block aa:bb:cc:dd:ee:01 unknown-phone

# 5. Stop cleanly and restore firewall & network state
.\virtualap.exe stop
```

---

## 💻 CLI Reference

The CLI binary (`virtualap.exe`) mirrors the command contract of `VirtualAP`, making it easy to automate via scripts or integrate into third-party tools.

| Command | Description |
| :--- | :--- |
| `virtualap start [options]` | Starts (or restarts) the hotspot in the background. Add `-f` for foreground logs or `--save` to persist to `ap.conf`. |
| `virtualap stop` | Stops the daemon, removes temporary firewall rules, stops Wi-Fi Direct, and cleans `run.state`. |
| `virtualap status` | Prints `key=value` runtime status (`running`, `ssid`, `gateway`, `upstream_iface`, `clients`, `started`, etc.). |
| `virtualap clients` | Lists connected devices (`mac ip hostname`) by merging live DHCP leases with Windows ARP tables (`GetIpNetTable2`). |
| `virtualap interfaces` | Lists active adapters with internet or VPN routes (`name:ipv4`) valid for `-o`. |
| `virtualap caps` | Probes Wi-Fi adapter capabilities, physical MAC, and TTL engine availability. |
| `virtualap block <mac> [name]` | Blocks a MAC address immediately and removes it from the allowlist. |
| `virtualap unblock <mac>` | Removes a MAC address from the blocklist. |
| `virtualap allow <mac> [name]` | Adds a MAC address to the allowlist and removes it from the blocklist. |
| `virtualap disallow <mac>` | Removes a MAC address from the allowlist (auto-disables `allow-only` if empty). |
| `virtualap allow-only [on\|off]` | Queries or toggles strict allowlist-only access control. |

<details>
<summary><b>View all <code>start</code> flags</b></summary>

| Flag | `ap.conf` Key | Default | Description |
| :--- | :--- | :--- | :--- |
| `-s` | `SSID` | *(required)* | Wi-Fi network name (1–32 bytes) |
| `-p` | `PASSWORD` | *(required)* | WPA2-Personal passphrase (8–63 characters) |
| `-o` | `UPSTREAM` | `auto` | `auto` or comma-separated adapter names (strict Kill-Switch order) |
| `-g` | `IP_GW` | `192.168.42.1` | Custom static IPv4 gateway address (`/24`) |
| `-d` | `DNS_SERVERS` | `1.1.1.1,8.8.8.8` | Comma-separated upstream IPv4 DNS servers |
| `-b` | `BAND` | `2` | Preferred Wi-Fi band (`2` for 2.4 GHz, `5` for 5 GHz) |
| `-T` | `TTL_FIX` | `0` | `1` enables outgoing `TTL=64` normalization |
| `-f`, `--foreground` | — | `false` | Run attached to the current console (`Ctrl+C` to stop) |
| `--save` | — | `false` | Save effective options to `%ProgramData%\VirtualAP\ap.conf` |

</details>

All persistent settings, device lists, and logs are stored cleanly under **`%ProgramData%\VirtualAP\`**.

---

## 🏗️ Architecture

The project is organized as a modular **Rust Cargo Workspace** with strict separation between kernel/network primitives and user interfaces:

```text
virtualap-win/
└── crates/
    ├── vap-core       # ap.conf & run.state I/O, strict validation, MAC list rules
    ├── vap-radio      # WinRT WiFiDirectAdvertisementPublisher & WLAN capability probe
    ├── vap-net        # Win32 IpHelper: static gateway, NotifyIpInterfaceChange, ARP & VPN routes
    ├── vap-firewall   # Temporary Windows Defender Firewall COM rules (RAII Drop cleanup)
    ├── vap-dhcp-dns   # RFC 2131 DHCPv4 (Winsock IP_PKTINFO) + Async Tokio DNS forwarder
    ├── vap-nat        # Dual-handle WinDivert 2.2 SNAT/DNAT engine, TTL=64, MSS Clamping, Kill-Switch
    ├── vap-cli        # virtualap.exe: CLI, background upstream monitor, Named Pipe IPC server
    └── vap-gui        # virtualap-gui.exe: Tauri v2 desktop app (RTL/LTR, Wi-Fi QR, auto-UAC)
```

### How Packet Forwarding Works
* **Zero Impact on Host Traffic:** The WinDivert inbound kernel filter intercepts only the dedicated NAT port range (`40000–59999`) and ICMP responses, leaving normal Windows traffic untouched.
* **Lock-Free Translation:** Active TCP, UDP, and ICMP mappings (including embedded ICMP errors for Path MTU Discovery) are stored in a concurrent `DashMap` with automatic idle reaping.
* **No Unsigned Drivers:** Dynamically loads the officially EV-signed `WinDivert.dll` / `WinDivert64.sys` at runtime—no Windows Test Mode required.

---

## 🛠️ Build from Source

### Prerequisites
* [Rust stable](https://rustup.rs/) (`x86_64-pc-windows-msvc`)
* Visual Studio Build Tools (Desktop development with C++)
* [WinDivert 2.2.2-A](https://github.com/basil00/WinDivert/releases) (`x64/WinDivert.dll` and `x64/WinDivert64.sys`)

### Compile
```powershell
git clone [https://github.com/abdullah14120/virtualap-win.git](https://github.com/abdullah14120/virtualap-win.git)
cd virtualap-win

# Run unit tests across all crates
cargo test --workspace

# Build both the CLI engine and Tauri v2 GUI
cargo build --release -p vap-cli -p vap-gui
```

Copy `WinDivert.dll` and `WinDivert64.sys` next to `target\release\virtualap.exe` and `target\release\virtualap-gui.exe`.

> **Tip:** Pushing a version tag (`git tag v0.1.0 && git push origin v0.1.0`) triggers the included **GitHub Actions** workflow to run tests, compile both binaries, bundle WinDivert 2.2.2, generate `SHA256SUMS.txt`, and publish a GitHub Release automatically.

---

## ⚠️ Limitations & Notice

* **Windows Wi-Fi Direct Driver Constraints:** Unlike Linux `hostapd`, Windows' `WiFiDirectLegacySettings` API enforces WPA2-Personal and manages hidden SSIDs, manual channels, and channel width automatically at the WLAN driver level.
* **IPv6:** Currently operates in IPv4-only mode on Windows; IPv6 client routing is planned for a future release.
* **TTL Fix Notice:** Modifying outgoing TTL (`-T 1`) alters tethering detection heuristics; ensure compliance with your carrier's terms of service.

---

## 🙏 Credits & License

* Inspired by the architecture, CLI contract, and design language of [**ravindu644/VirtualAP**](https://github.com/ravindu644/VirtualAP).
* Powered by [**WinDivert**](https://github.com/basil00/WinDivert) for kernel-level packet interception and injection on Windows.

Licensed under the **GNU General Public License v3.0** — see [LICENSE](LICENSE) for details.

---

<div align="center">

**If VirtualAP for Windows saved you from Windows ICS headaches, consider giving it a ⭐!**

</div>
