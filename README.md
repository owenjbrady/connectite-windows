# Connectite for Windows

Connectite is an easy software router. It lets this computer share a connection with other devices.

You pick two sides, then start.

The **WAN** is the connection this computer already has. That might be Ethernet, Wi-Fi, or no internet at all. Choose it first. When devices need the internet, their traffic leaves through the WAN.

The **LAN** is the network Connectite creates. Choose an Ethernet adapter, or a Wi-Fi broadcast, for the devices that will use it. Connectite is their gateway. It gives them addresses, names such as connectite.lan, a clock, and a status page, and it sends their internet traffic out the WAN.

To feed another router, plug the LAN adapter into that router's WAN port. Use two different adapters when you can. The WAN adapter stays on its current network. The LAN adapter becomes the new network. The computer stays awake while routing, including with the lid closed.

Choose no internet when the LAN should stand on its own. Devices can still reach this computer and each other.

## Screenshots

These pictures are the Connectite window on this computer. The adapter names are examples.

Ethernet is the internet connection. The LAN is a Wi-Fi broadcast.

![Ethernet as the WAN and a Wi-Fi hotspot as the LAN.](docs/images/ethernet-to-wifi.png)

Wi-Fi is the internet connection. The LAN is an Ethernet adapter.

![Wi-Fi as the WAN and Ethernet as the LAN.](docs/images/wifi-to-ethernet.png)

The same Wi-Fi adapter is both. Connectite asks before it disconnects that Wi-Fi. The hotspot can share the internet only when another adapter, such as Ethernet, is online.

![Wi-Fi as the WAN and a Wi-Fi hotspot as the LAN.](docs/images/wifi-to-wifi.png)

Press **Help** in the Connectite window for the same guide while the app is open.

## What you need

Windows 10 or Windows 11. Connectite uses Python 3.15 or newer, with Tk. No extra Python packages are required. The setup program installs Python when this computer does not already have a new enough copy.

The first time a share starts, approve the administrator prompt. Closing the window does not stop a share that is running. Open Connectite again and press **Stop sharing**. That returns the LAN adapter to a normal DHCP client.

## Install

Build the setup program, then double-click it:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\build.ps1
```

That writes `dist\Connectite-Setup.exe`. Double-click it. Connectite installs for your user in `%LOCALAPPDATA%\Programs\Connectite`. It does not need an administrator password. Shortcuts go on the desktop and in the Start menu. They open `pythonw.exe`, so no command window sits behind the app.

The setup program looks for Python 3.15 or newer with Tk. A newer final release is used when one is already installed. When none is found, it downloads Python 3.15.3 from python.org, checks the published checksum, and installs that copy for the current user. An older Python, such as 3.14 or 3.11, is left in place. Removing Connectite does not remove Python.

From this folder, when Python is already installed, this also works:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

Sharing still asks for administrator approval the first time, because it changes the adapter and the firewall.

Remove Connectite from Settings, under Apps. That removes the shortcuts and the program files. It does not stop a share that is already running, and it does not delete `%APPDATA%\Connectite`.

## Use

Choose the WAN first, then the LAN, then press **Start sharing**. The WAN can be no internet, and the LAN still comes up as a private network.

Pin a device to keep its address, and give it a name such as asus.lan. **Stay awake while routing** keeps the lid from suspending the computer. Closing the window leaves the router, DHCP, the status page, and the clock running.

**Stop sharing** turns the LAN adapter back into a DHCP client. It does not put back a static address that was there before. Removing Connectite does not stop a share that is already running. Stop it in Connectite first.

### Addresses

Open **IP range and DNS** before starting if you want to change the defaults.

- IPv4 can be 10.42.0.1/24, 192.168.137.1/24, 192.168.42.1/24, 172.16.42.1/24, 10.10.10.1/24, or an address you type. The prefix can be from /16 to /28.
- The IPv4 DHCP pool can be the standard range, the whole network except the gateway, 20 addresses, or a first and last address you choose. Standard on 10.42.0.1/24 is 10.42.0.10 through 10.42.0.254.
- IPv6 can stay on the prefix from the internet connection, or use fd42:4242:4242::/64, fd00:10:42::/64, fd12:3456:789a::/64, or a /64 you type. With no internet, the automatic choice is fd42:4242:4242::1/64.
- The IPv6 DHCP pool can be ::100–::1ff, ::2–::ffff, 20 addresses, or a first and last host you choose.
- DNS can stay on this computer, or use Cloudflare, Google, Quad9, or up to four addresses you enter.

Turning IPv4 and DHCP off greys the IPv4 address, the IPv4 DHCP pool, and pinned addresses. Turning IPv6 and DHCP off greys the IPv6 address and the IPv6 DHCP pool. DNS stays available while either one is on.

A share that is already running keeps its current ranges and DNS until you stop it and start it again. Pinned addresses also apply the next time sharing starts.

### Status page

While sharing is running, open a browser on a device that is on the LAN and go to http://connectite.lan/ when DNS is This computer. You can also use the gateway address directly, such as http://10.42.0.1/ with the usual range.

That page is separate from the Connectite window. It shows the gateway, the battery, the WAN connection, and the devices Connectite can see. It does not show the Wi-Fi password.

Closing the window leaves the page up. Stop sharing takes it down.

### Wi-Fi

The broadcast name, encryption, and frequency appear only when the LAN is a Wi-Fi adapter.

Windows can broadcast **WPA2 Personal**. The password is 8 to 63 characters. WPA3 Personal, Enhanced Open, and Open are in the list. Start sharing reports an error for those. It does not silently switch them to WPA2.

Frequency can be Automatic, 2.4 GHz, or 5 GHz. Windows chooses the channel.

Connectite tries the Windows hosted network first, so the addresses you chose are the ones devices receive. If that network cannot start, and a WAN is connected, Connectite can use the Windows Mobile Hotspot instead. That path is WPA2 only, needs a /24, and Windows hands out the addresses. A Wi-Fi share with no internet does not use it. Use an Ethernet adapter for a different prefix length.

A Wi-Fi broadcast on the same adapter as the WAN disconnects that Wi-Fi. Connectite asks before it does that. It also asks before it takes the Ethernet adapter that currently carries the default route.

### Start at login

Turn on **Start sharing when I log in** after a share has been started once. Connectite starts that saved share when you log in, without opening the window. Windows asks for administrator approval.

## Check

From this folder:

```powershell
py -3 connectite.py --check
```

This prints Python, whether the window is elevated, and the Ethernet and Wi-Fi adapters. It does not change them.

```powershell
py -3 connectite.py --test
py -3 connectite.py --check-ui
```

`--test` checks addresses, DNS, DHCP replies, and that closing the window is not wired to stop a share. `--check-ui` builds the window and closes it. Neither one starts a share.

## Settings

`%APPDATA%\Connectite\settings.json` keeps the choices, including the Wi-Fi password. Windows permissions on that file allow your user to read it.

`%PROGRAMDATA%\Connectite` keeps the running share: `status.json`, `state.json`, and `engine.log`. The log does not contain the Wi-Fi password. Stop sharing, or `py -3 connectite.py --restore`, uses `state.json` to return the LAN adapter to DHCP.

## Troubleshooting

**Windows asks for administrator approval.** Approve it. Sharing changes the adapter, the firewall, and DHCP. After Stop sharing, the next start asks again.

**The prompt was dismissed.** Press Start sharing again and approve it.

**IPv6 says it is waiting for a prefix.** The upstream router has not delegated a prefix yet. A private prefix you chose does not wait.

**The Wi-Fi choices include WPA3, but start fails.** This Windows app can broadcast WPA2 Personal. Pick that, or share over Ethernet.

**The hotspot came up on a different address.** The hosted network was not available, so Windows used Mobile Hotspot. That path needs a /24 and uses Windows DHCP. Ethernet can use the other ranges.

**A router on the LAN has an address, but the devices behind it do not.** IPv6 DHCP hands that router one of the spare prefixes when upstream delegated a larger block. The router has to request a prefix.

**Stop sharing did not return the cable to the house network.** Press Stop sharing again, or run `py -3 connectite.py --restore` and approve the prompt. Connectite always turns that adapter into a DHCP client.
