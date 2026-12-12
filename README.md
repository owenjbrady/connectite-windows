# Connectite for Windows

Connectite is an easy software router for Windows. This is v0.8.14, and it's in beta. It shares your internet connection with other devices. You can take a phone hotspot over Wi-Fi and send it out through Ethernet to wired devices, such as another router. You can plug an Android phone in over USB, turn on USB tethering, and share that internet the same way. You can also take wired internet and make your own wireless network. It works on any Windows computer. You're only limited by the adapters connected to it.

## Install

From this folder, build the setup program:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\build.ps1
```

That gives you `dist\Connectite-Setup.exe`. Double-click it. Connectite installs for your user in `%LOCALAPPDATA%\Programs\Connectite`. It doesn't ask for an administrator password. Shortcuts land on the desktop and in the Start menu. They open with `pythonw.exe`, so you don't get a command window sitting behind the app.

The setup looks for Python 3.15 or newer, with Tk. If that's already installed, it uses it, and it won't replace a copy that works. If it can't find one, it downloads Python 3.15.3 from python.org, checks the published checksum, and installs that copy for you. An older Python, such as 3.14 or 3.11, is left alone. Removing Connectite doesn't remove Python.

If Python is already installed, this works too:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

You pick a WAN and a LAN, then start sharing.

The **WAN** is the connection this computer is already using. That can be Ethernet, Wi-Fi, a USB Android phone, or no internet at all. Pick it first. Traffic from the other devices goes out that way.

For a phone, plug it in and turn on USB tethering. Connectite shows it as Android phone, or with the phone's name when Windows has one. The LAN is still Wi-Fi or another Ethernet adapter. The phone stays the internet connection. It isn't a choice for the LAN.

The **LAN** is the network Connectite sets up for those devices. Use an Ethernet adapter, or have this computer broadcast Wi-Fi. This computer is the gateway. It hands out addresses, names like connectite.lan, and a status page, and it sends their internet traffic out the WAN.

The lists name the chip, where it is plugged in, and the Windows name. Info under each list opens the driver and that adapter's advanced settings. That is how you tell two similar adapters apart.

If you are feeding another router, plug the LAN adapter into that router's WAN port. The WAN and the LAN each need their own adapter. The WAN adapter stays on the network it is already on. The LAN adapter becomes the new network. The computer stays awake the whole time it is routing, even with the lid closed.

If you pick no internet, you still get the local network. Devices can reach this computer and each other. They just don't get out to the internet.

Windows asks you to approve it as administrator. Closing the window hides Connectite in the notification area and doesn't stop a share that's running. Left-click the icon to open the window. Right-click it for Start, Stop, Open, Help, About, Update, and Quit. Start is grey while a share is running, and Stop is grey when it is not. **Update** downloads the latest release from GitHub and opens it again. A share that is already running stays up. **Quit** stops the share and closes Connectite. Press **Stop sharing** when you want the share down and the window left open. That puts the LAN adapter back on DHCP.

## Screenshots

In this one, Ethernet is the internet connection and the LAN is a Wi-Fi broadcast. The names in the pictures are made up.

![Ethernet in, and a Wi-Fi broadcast out.](docs/images/ethernet-to-wifi.png)

The other way around works too. Wi-Fi comes in, and the LAN is an Ethernet adapter. The broadcast settings stay hidden, because the LAN isn't Wi-Fi.

![Wi-Fi in, and Ethernet out.](docs/images/wifi-to-ethernet.png)

Wi-Fi can come in on one adapter while a second adapter broadcasts the LAN. You need an adapter for each. The WAN adapter stays on its network. The other one is the hotspot.

![Wi-Fi in, and a Wi-Fi hotspot out.](docs/images/wifi-to-wifi.png)

The **Help** button in the window has the same guide.

## What you need

Windows 10 or Windows 11. Connectite uses Python 3.15 or newer, with Tk. It doesn't need any extra Python packages. The setup program installs Python when this computer doesn't already have a new enough copy.

## Check this computer

From this folder:

```powershell
py -3 connectite.py --check
```

This prints Python, whether the window is running as administrator, and the Ethernet and Wi-Fi adapters. It doesn't change them.

```powershell
py -3 connectite.py --test
py -3 connectite.py --check-ui
```

`--test` checks addresses, DNS, and DHCP replies, and that closing the window doesn't stop a share. `--check-ui` builds the window and closes it. Neither of those starts a share.

## Use

Open **Connectite** from the desktop shortcut or the Start menu.

Pick the WAN first, then the LAN, then press **Start sharing**. No internet is fine for the WAN. A USB Android phone is fine too, once USB tethering is on. The LAN still comes up as a private network. To feed another router, plug the LAN adapter into that router's WAN port. If Windows has no NAT of its own, Connectite uses Internet Connection Sharing. That needs a /24, and Windows hands out the addresses.

You can pin a device so it keeps the same address, and give it a name like asus.lan. **Stay awake while routing** keeps the computer from sleeping when you close the lid. Closing the window or minimizing it hides Connectite in the notification area. Left-click the icon to open the window. Right-click it for Start, Stop, Open, Help, About, Update, and Quit. Sharing keeps running until you press **Stop sharing** or **Quit**. Quit also closes Connectite. **Stop sharing** puts the LAN adapter back on DHCP and leaves the window open. It doesn't bring back an address you had set by hand.

### Status page

While sharing is on, open a browser on a device that's on the LAN and go to http://connectite.lan/ when DNS is This computer. The gateway address works too, such as http://10.42.0.1/ with the usual range.

The page isn't the Connectite window. The router serves it on the LAN. It shows the gateway, the battery, the WAN connection, and the devices Connectite can see. The Wi-Fi password isn't on it.

connectite.lan starts working once the device picks up a new address. Closing the window leaves the page up. Stop sharing and it goes away.

Open **IP range and DNS** before you start if you want something other than the defaults.

- For IPv4 you can use 10.42.0.1/24, 192.168.137.1/24, 192.168.42.1/24, 172.16.42.1/24, 10.10.10.1/24, or type your own. The prefix can be from /16 to /28.
- The IPv4 DHCP pool can be the standard range, the whole network except the gateway, 20 addresses, or a first and last address you pick. Standard on 10.42.0.1/24 is 10.42.0.10 through 10.42.0.254.
- IPv6 can follow the prefix from the internet connection, or you can use fd42:4242:4242::/64, fd00:10:42::/64, fd12:3456:789a::/64, or type a /64. Taking it from the internet connection gives devices a public prefix. A range you pick yourself is a private IPv6 network. With no internet, the automatic choice is fd42:4242:4242::1/64.
- The IPv6 DHCP pool can be ::100–::1ff, ::2–::ffff, 20 addresses, or a first and last host you pick.
- DNS can stay on this computer, or you can use Cloudflare, Google, Quad9, or up to four addresses you enter.

Turning **IPv4 and DHCP** off greys out the IPv4 address, the IPv4 DHCP pool, and the pinned addresses. Turning **IPv6 and DHCP** off greys out the IPv6 address and the IPv6 DHCP pool. DNS stays available while either one is on.

If a share is already running, it keeps the ranges and DNS it started with. Stop it and start it again when you want a change to take effect. Pinned addresses take effect the next time sharing starts.

The Wi-Fi name, encryption, and frequency only show up when the LAN is a Wi-Fi adapter. That's the network Connectite is broadcasting. Windows can broadcast **WPA2 Personal**. The password is 8 to 63 characters. WPA3 Personal, Enhanced Open, and Open are in the list, but Start sharing stops with an error instead of quietly switching them to WPA2. Frequency can be Automatic, 2.4 GHz, or 5 GHz. Windows picks the channel.

Connectite tries the Windows hosted network first, so devices get the addresses you picked. If that can't start, and a WAN is connected, it can fall back to the Windows Mobile Hotspot. That fallback is WPA2 only, it needs a /24, and Windows hands out the addresses. A Wi-Fi share with no internet doesn't use that fallback. Use Ethernet if you want a different prefix length.

The WAN and the LAN each need their own adapter. If you pick the Ethernet adapter this computer is using for the internet as the LAN, Connectite asks before it takes it.

Turn on **Start sharing when I log in** after you've started a share once. Connectite brings that saved share up when you log in, without opening the window. Windows will ask for administrator approval again.

## Where the settings live

`%APPDATA%\Connectite\settings.json` keeps your choices, including the Wi-Fi password. Only your user can read that file.

`%PROGRAMDATA%\Connectite` keeps the running share: `status.json`, `state.json`, and `engine.log`. The log doesn't contain the Wi-Fi password. Stop sharing, or `py -3 connectite.py --restore`, uses `state.json` to put the LAN adapter back on DHCP.

## Remove

Remove Connectite from Settings, under Apps. That takes off the shortcuts and the program files. It doesn't stop a share that's already running, and it doesn't delete `%APPDATA%\Connectite`. Stop the share in Connectite first if you want it down. Removing Connectite doesn't remove Python.

## Troubleshooting

**Windows asks for administrator approval.** Approve it. Sharing changes the adapter, the firewall, and DHCP. After you stop, the next start asks again.

**You dismissed the prompt.** Press Start sharing again and approve it.

**IPv6 says it's waiting for a prefix.** The router upstream hasn't given this computer a prefix yet. A private prefix you picked doesn't wait.

**WPA3 is in the list, but start fails.** This Windows app can broadcast WPA2 Personal. Pick that, or share over Ethernet.

**The hotspot came up on a different address.** The hosted network wasn't available, so Windows used Mobile Hotspot. That path needs a /24 and uses Windows DHCP. Ethernet can use the other ranges.

**A router on the LAN has an address, but the devices behind it don't.** If upstream handed over a bigger block, IPv6 DHCP can give that router one of the spare prefixes. The router has to ask for a prefix. Connectite won't assign one until it does.

**Stop sharing didn't put the cable back on the house network.** Press Stop sharing again, or run `py -3 connectite.py --restore` and approve the prompt. Connectite always puts that adapter back on DHCP.


