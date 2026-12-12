# Connectite for Windows

Connectite (`v0.8.23` beta) is a lightweight, zero-dependency software router for Windows 10 and Windows 11. Pair any upstream **WAN**—Ethernet, Wi-Fi, a USB-tethered Android phone, or no internet at all—with an Ethernet or Wi-Fi **LAN**, and Connectite handles IPv4/IPv6 addressing, DHCPv4/DHCPv6, prefix delegation, local `.lan` DNS, NTP, NAT, and a live status page across whichever adapters you have connected.

## Download & Install

Download [Connectite-Setup.exe](https://github.com/owenjbrady/connectite-windows/releases/download/v0.8.23/Connectite-Setup.exe) and run it, or build the setup executable from source:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\build.ps1
```

Running `dist\Connectite-Setup.exe` installs Connectite per-user under `%LOCALAPPDATA%\Programs\Connectite` without requiring administrator rights, and creates Desktop and Start Menu shortcuts that launch via `pythonw.exe` (no background console window).

- **Python runtime**: The installer detects any existing **Python 3.11 or newer** installation with Tk support and leaves it untouched. If none is found, it downloads the official Python 3.15.3 installer from `python.org`, verifies its SHA-256 checksum, and installs it for the current user. Older Python versions (such as 3.10) are left alone, and uninstalling Connectite does not remove Python.
- **Install from an existing Python environment**:
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
  ```

## How It Works

1. **Pick a WAN (Upstream)**: Choose your existing internet connection—Ethernet, Wi-Fi, a USB-tethered Android phone, or **No internet** for an isolated local network.
   - **Android USB tethering**: Connect your phone over USB and enable USB tethering on the handset. Connectite displays it as `Android phone` (with the device model when Windows exposes one) and keeps it strictly as an upstream WAN option.
2. **Pick a LAN (Downstream)**: Choose any Ethernet adapter or Wi-Fi adapter to host the new network. This computer acts as the gateway, assigning addresses, resolving local names such as `connectite.lan`, serving a status page, and forwarding traffic out the WAN.
   - Adapter lists include the chipset, bus/port location, and Windows interface name; driver details and advanced adapter settings stay hidden under an **Info ˅** toggle beneath each list so similar hardware stays easy to tell apart.
   - **Feeding another router**: Connect your LAN Ethernet adapter to the downstream router's WAN port. Keep WAN and LAN on separate adapters. When **Stay awake while routing** is enabled, Connectite prevents the machine from sleeping—even when a laptop lid is closed.
   - **Local-only mode**: Without a WAN, connected devices can still communicate with this computer and one another on the private LAN.
3. **Approve elevation & share**: Windows prompts for administrator approval when starting or stopping a share because Connectite configures IP addresses, firewall rules, NAT, and privileged DHCP/DNS/HTTP sockets.

## Screenshots

Ethernet WAN shared over a Wi-Fi hotspot (adapter names shown are illustrative):

![Ethernet in, and a Wi-Fi broadcast out.](docs/images/ethernet-to-wifi.png)

Wi-Fi WAN shared over an Ethernet adapter (note: **Broadcast network** settings stay directly visible in the main window regardless of LAN choice):

![Wi-Fi in, and Ethernet out.](docs/images/wifi-to-ethernet.png)

Wi-Fi WAN on one adapter shared via a second Wi-Fi adapter acting as the hotspot (each side requires its own physical adapter):

![Wi-Fi in, and a Wi-Fi hotspot out.](docs/images/wifi-to-wifi.png)

The **Help** button inside Connectite opens the same reference guide.

## Requirements & Diagnostics

- **OS**: Windows 10 or Windows 11
- **Python**: Python 3.11 or newer with Tk (no third-party Python packages required)

Run non-destructive diagnostics from the repository folder:

```powershell
py -3 connectite.py --check
py -3 connectite.py --test
py -3 connectite.py --check-ui
```

- `--check` prints the Python version, elevation state, and detected Ethernet/Wi-Fi adapters without altering settings.
- `--test` runs the unit and protocol test suite (addressing, DNS, DHCP, UI state, and packaging contracts).
- `--check-ui` builds and closes the Tkinter window to verify GUI initialization.

## Usage

Launch **Connectite** from the Desktop or Start Menu shortcut, pick your WAN and LAN, and click **Start sharing**.

### Network, DNS & Wi-Fi Options
Adjust **IP range and DNS** before starting a share to customize defaults (changes apply the next time a share starts; pinned devices also apply on the next start):

- **IPv4 gateway**: `10.42.0.1/24`, `192.168.137.1/24`, `192.168.42.1/24`, `172.16.42.1/24`, `10.10.10.1/24`, or a custom subnet from `/16` to `/28`.
- **IPv4 DHCP pool**: Standard range (e.g., `10.42.0.10–10.42.0.254` on `10.42.0.1/24`), entire subnet excluding the gateway, 20 addresses, or custom start/end bounds.
- **IPv6 prefix**: Follow the upstream connection for public addressing, choose `fd42:4242:4242::/64`, `fd00:10:42::/64`, or `fd12:3456:789a::/64`, or enter a custom `/64`. (In local-only mode, automatic defaults to `fd42:4242:4242::1/64`.)
- **IPv6 DHCP pool**: `::100–::1ff`, `::2–::ffff`, 20 addresses, or custom host bounds.
- **Protocol toggles**: Disabling **IPv4 and DHCP** disables IPv4 gateway/pool/pin inputs; disabling **IPv6 and DHCP** disables IPv6 prefix/pool inputs. DNS remains configurable while either protocol is enabled.
- **DNS**: Keep DNS on this computer (enables `connectite.lan` and pinned `.lan` names), or use Cloudflare, Google, Quad9, or up to four custom DNS servers.
- **Wi-Fi hotspot**: Broadcast settings stay directly visible in the main window and apply when a Wi-Fi adapter is selected as the LAN. Windows supports **WPA2 Personal** with an 8–63 character passphrase on **Automatic**, **2.4 GHz**, or **5 GHz** (Windows chooses the channel automatically; click **Wi-Fi QR** to display a scannable phone QR code). WPA3 Personal, Enhanced Open, and Open appear in the list for parity with an inline warning, and **Start sharing** fails explicitly rather than silently downgrading security.
  - Connectite tries Windows Hosted Network first so your custom subnet and DHCP settings apply. If unavailable and a WAN is active, it falls back to Windows Mobile Hotspot (WPA2 only, `/24` subnet, Windows-managed DHCP). Local-only Wi-Fi shares do not use that fallback—use Ethernet for non-`/24` local-only shares.
  - If your Windows edition lacks `MSFT_NetNat` (`WinNAT`), Connectite falls back to Internet Connection Sharing (requires a `/24` subnet with Windows-managed DHCP).
  - If you select your current internet Ethernet adapter as the LAN, Connectite prompts for confirmation before taking it over.

### Tray, Autostart & Status Page
- **System tray**: Closing or minimizing the window hides Connectite to the notification area while routing stays up. Left-click to reopen; right-click for **Start**, **Stop**, **Open**, **Help**, **About**, **Update**, and **Quit**.
- **Update & Stop**: **Update** fetches the latest GitHub release and restarts Connectite while keeping an active share online. **Stop sharing** restores the LAN adapter to DHCP and leaves the window open (previously set static IPs are not restored). **Quit** stops sharing and exits.
- **Stay awake while routing**: Prevents suspend and lid-close sleep for the duration of the share.
- **Start sharing when I log in**: Available once you have started a share; resumes your saved configuration on login without opening the window (UAC confirmation is still required).
- **Status page & live stats**: While sharing is running, Connectite shows live down/up rates, any hotspot link-speed/fallback note, and a clickable link to `http://connectite.lan:53902/` (when DNS is set to *This computer*) or the gateway IP (such as `http://10.42.0.1:53902/`, or the fallback port shown in the window if `53902` is in use). The page displays gateway details, battery status, WAN connection, and visible clients—never the Wi-Fi passphrase.

## Configuration & Uninstall

- **User settings**: `%APPDATA%\Connectite\settings.json` (including the Wi-Fi passphrase, restricted to your Windows user account).
- **Runtime state & logs**: `%PROGRAMDATA%\Connectite` holds `status.json`, `state.json` (used by **Stop sharing** and `py -3 connectite.py --restore` to return the LAN adapter to DHCP), and `engine.log` (passphrases redacted).
- **Uninstall**: Remove **Connectite** from **Windows Settings → Apps**. This removes shortcuts and program files while leaving `%APPDATA%\Connectite` and Python untouched (stop any running share in Connectite first if you want it taken down).

## Troubleshooting

- **Windows prompts for administrator approval**: Approve the UAC prompt so Connectite can configure adapters, firewall rules, and DHCP; if cancelled, click **Start sharing** again.
- **IPv6 reports "waiting for a prefix"**: Upstream has not delegated or advertised an IPv6 prefix yet; choosing a private prefix starts immediately.
- **WPA3 / Enhanced Open fails to start**: Windows hotspot broadcasting in Connectite supports WPA2 Personal—switch to WPA2 Personal or share over Ethernet.
- **Hotspot starts on a different subnet**: Hosted Network was unavailable on your driver, so Connectite fell back to Windows Mobile Hotspot (which enforces `/24` and Windows DHCP).
- **Downstream router receives an address, but clients behind it do not**: When upstream supplies a larger block (such as a `/62` or `/56`), Connectite delegates spare `/64` prefixes via DHCPv6-PD once the downstream router requests one.
- **LAN Ethernet adapter did not return to DHCP after stopping**: Click **Stop sharing** again, or run `py -3 connectite.py --restore` and approve the UAC prompt.

