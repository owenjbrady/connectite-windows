# Connectite for Windows

Connectite (`v0.8.24` beta) is an easy software router for Windows 10 and Windows 11 with no extra Python packages required. Pair any **WAN** (Ethernet, Wi-Fi, a USB-tethered Android phone, or no internet) with an Ethernet or Wi-Fi **LAN**, and Connectite handles IPv4 and IPv6 addresses, DHCP, prefix delegation, local `.lan` names, NTP, NAT, and a status page on whatever adapters you have connected.

## Download and install

Download [Connectite-Setup.exe](https://github.com/owenjbrady/connectite-windows/releases/download/v0.8.24/Connectite-Setup.exe) and run it, or build the setup program from source:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\build.ps1
```

Running `dist\Connectite-Setup.exe` installs Connectite for your user in `%LOCALAPPDATA%\Programs\Connectite` without asking for an administrator password. It creates Desktop and Start Menu shortcuts that launch with `pythonw.exe`, so you don't get a console window sitting behind the app.

The installer checks for any existing **Python 3.11 or newer** installation with Tk and uses it as-is. If none is found, it downloads the official Python 3.15.3 installer from `python.org`, verifies the SHA-256 checksum, and installs it for your user. Older versions like Python 3.10 are left alone, and removing Connectite doesn't remove Python.

If Python is already installed, you can also run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

## How it works

1. **Pick a WAN**: Choose the internet connection this computer already uses: Ethernet, Wi-Fi, a USB-tethered Android phone, or **No internet** for a local-only network.
   - For an Android phone, plug it in over USB and turn on USB tethering on the phone. Connectite shows it as `Android phone` (with the model name when Windows has one) and only offers it as a WAN.
2. **Pick a LAN**: Choose any Ethernet or Wi-Fi adapter to host the new network. This computer acts as the gateway, handing out addresses, resolving local names like `connectite.lan`, serving the status page, and sending traffic out the WAN.
   - Each adapter list shows the chip, bus or USB port, and Windows interface name. Driver info and advanced settings are tucked under the **Info** toggle below each list so similar adapters stay easy to tell apart.
   - To feed another router, plug the LAN Ethernet adapter into that router's WAN port. Keep WAN and LAN on separate adapters. When **Stay awake while routing** is turned on, the computer stays awake even with a laptop lid closed.
   - With no internet selected, devices on the LAN can still reach this computer and each other on the private network.
3. **Approve elevation and share**: Windows asks for administrator approval when starting or stopping a share so Connectite can configure IP addresses, firewall rules, NAT, and DHCP/DNS/HTTP ports.

## Screenshots

Ethernet WAN shared over a Wi-Fi hotspot (the adapter names in these shots are made up):

![Ethernet in, and a Wi-Fi broadcast out.](docs/images/ethernet-to-wifi.png)

Wi-Fi WAN shared over an Ethernet adapter:

![Wi-Fi in, and Ethernet out.](docs/images/wifi-to-ethernet.png)

Wi-Fi WAN on one adapter shared out through a second Wi-Fi adapter acting as the hotspot (each side needs its own physical adapter):

![Wi-Fi in, and a Wi-Fi hotspot out.](docs/images/wifi-to-wifi.png)

The **Help** button inside Connectite opens the same guide.

## Requirements and checks

- Windows 10 or Windows 11
- Python 3.11 or newer with Tk (no third-party Python packages needed)

You can run checks from the repository folder without changing network settings:

```powershell
py -3 connectite.py --check
py -3 connectite.py --test
py -3 connectite.py --check-ui
```

- `--check` prints the Python version, whether you are running as administrator, and the detected Ethernet and Wi-Fi adapters.
- `--test` runs the unit and protocol tests (addressing, DNS, DHCP, UI state, and installer checks).
- `--check-ui` builds and closes the Tkinter window to verify the GUI starts cleanly.

## Usage

Open **Connectite** from the Desktop or Start Menu shortcut, pick your WAN and LAN, and click **Start sharing**.

### Network, DNS, and Wi-Fi options

Adjust **IP range and DNS** before starting a share if you want something other than the defaults. Range, DNS, and pinned device changes take effect the next time you start sharing.

- **IPv4 gateway**: `10.42.0.1/24`, `192.168.137.1/24`, `192.168.42.1/24`, `172.16.42.1/24`, `10.10.10.1/24`, or a custom subnet from `/16` to `/28`.
- **IPv4 DHCP pool**: standard range (such as `10.42.0.10` to `10.42.0.254` on `10.42.0.1/24`), whole subnet except the gateway, 20 addresses, or custom start and end addresses.
- **IPv6 prefix**: follow the upstream connection for public IPv6 addresses, pick `fd42:4242:4242::/64`, `fd00:10:42::/64`, or `fd12:3456:789a::/64`, or type a custom `/64`. With no internet, automatic defaults to `fd42:4242:4242::1/64`.
- **IPv6 DHCP pool**: `::100` to `::1ff`, `::2` to `::ffff`, 20 addresses, or custom host bounds.
- **Protocol toggles**: turning off **IPv4 and DHCP** disables IPv4 gateway, pool, and pin inputs. Turning off **IPv6 and DHCP** disables IPv6 prefix and pool inputs. DNS stays available while either one is on.
- **DNS**: keep DNS on this computer (enables `connectite.lan` and pinned `.lan` names), or use Cloudflare, Google, Quad9, or up to four custom DNS servers.
- **Wi-Fi hotspot**: broadcast settings appear when a Wi-Fi adapter is selected as the LAN. Windows supports **WPA2 Personal** with an 8 to 63 character password (masked by default, with a **Show** button to reveal it when needed) on **Automatic**, **2.4 GHz**, or **5 GHz** (Windows chooses the channel automatically). Click **Wi-Fi QR** to display a QR code phones can scan to join. WPA3 Personal, Enhanced Open, and Open are listed with a warning, and **Start sharing** stops with an error instead of quietly switching them to WPA2.
  - Connectite tries Windows Hosted Network first so your custom subnet and DHCP settings apply. If that isn't available and a WAN is active, it falls back to Windows Mobile Hotspot (WPA2 only, `/24` subnet, Windows DHCP). Local-only Wi-Fi shares don't use that fallback, so use Ethernet if you want a non-`/24` local-only network.
  - If your Windows edition doesn't have `MSFT_NetNat` (`WinNAT`), Connectite falls back to Internet Connection Sharing (requires a `/24` subnet with Windows DHCP).
  - If you pick the Ethernet adapter currently carrying your internet as the LAN, Connectite asks before taking it over.

### Tray, autostart, and status page

- **System tray**: closing or minimizing the window hides Connectite in the notification area while sharing stays up. Left-click the icon to reopen the window, or right-click for **Start**, **Stop**, **Open**, **Help**, **About**, **Update**, and **Quit**.
- **Update, Stop, and Quit**: **Update** downloads the latest GitHub release and restarts Connectite without dropping an active share. **Stop sharing** puts the LAN adapter back on DHCP and leaves the window open (it doesn't restore an older static IP). **Quit** stops sharing and closes Connectite.
- **Stay awake while routing**: keeps the computer from sleeping even with the lid closed while sharing is active.
- **Start sharing when I log in**: turns on after you've started a share once, and starts your saved share when you log in without opening the window (Windows still asks for UAC approval).
- **Status page and live stats**: while sharing is running, Connectite shows live down/up speeds, any hotspot speed or fallback note, and a clickable link to `http://connectite.lan:53902/` (when DNS is *This computer*) or the gateway IP like `http://10.42.0.1:53902/` (or the fallback port shown in the window if `53902` is busy). The page shows gateway details, battery status, WAN connection, and connected devices. It never shows the Wi-Fi password.

## Settings and uninstall

- **User settings**: `%APPDATA%\Connectite\settings.json` saves your settings and is readable only by your Windows user. The Wi-Fi password is encrypted with Windows DPAPI for your Windows account rather than stored in plain text.
- **Runtime state and logs**: `%PROGRAMDATA%\Connectite` keeps `status.json`, `state.json` (used by **Stop sharing** and `py -3 connectite.py --restore` to return the LAN adapter to DHCP), and `engine.log` (without Wi-Fi passwords).
- **Uninstall**: remove **Connectite** from **Settings > Apps**. That takes off the shortcuts and program files while leaving `%APPDATA%\Connectite` and Python alone. Stop any active share in Connectite first if you want it shut down.

## Troubleshooting

**Windows asks for administrator approval.** Approve the UAC prompt so Connectite can change adapters, firewall rules, and DHCP. If you cancel it, click **Start sharing** again.

**IPv6 says it's waiting for a prefix.** Upstream hasn't delegated or advertised an IPv6 prefix yet. Picking a private prefix starts right away.

**WPA3 or Enhanced Open fails to start.** Connectite on Windows can only broadcast WPA2 Personal. Switch to WPA2 Personal or share over Ethernet.

**The hotspot started on a different subnet.** Hosted Network wasn't available on your Wi-Fi driver, so Connectite fell back to Windows Mobile Hotspot, which requires `/24` and Windows DHCP.

**A router on the LAN has an address, but devices behind it don't.** If upstream supplies a bigger block (such as a `/62` or `/56`), Connectite delegates spare `/64` prefixes over DHCPv6-PD once the downstream router asks for one.

**The LAN Ethernet adapter didn't go back to DHCP after stopping.** Click **Stop sharing** again, or run `py -3 connectite.py --restore` and approve the UAC prompt.
