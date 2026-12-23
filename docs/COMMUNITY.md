# For people helping others

Answers to paste, notes for ProtonDB, and drafts for posts.

## Troubleshooting

Start with System → Check connection. It names most problems, and "Fix" does what can
be done. To ask others, use "Save report" there: it has the check and the logs, without
names and addresses. Read it before you post it. **The output of `linmin-vpn check` does
have your friends' names and addresses.**

| Symptom | Likely cause | What to do |
|---|---|---|
| Friends see you, but not your game | firewall, or the game listens elsewhere | Settings → Network → "Open the firewall for games". Then have them join by your 26.x address |
| "Friends cannot reach" names your game in the check | it listens on `127.0.0.1` or on the home network's address only | set its server address to `0.0.0.0`, or leave it empty |
| The game does not show up in the LAN list | it announces itself by broadcast on another interface | Settings → Network → "Send LAN searches to the VPN", or join by address |
| Joining works, then freezes when loading | large packets get lost on the way | "Fix" in the connection check lowers the MTU |
| High ping, "through Radmin's servers" | both routers block direct connections | turn on UPnP in one of the two routers |
| Another VPN is on and nothing connects | its routes come first | "Fix", or turn the other VPN off |
| Stuck on connecting, then a message about the Radmin servers | no way to Famatech's servers | try another network; check whether Radmin works for others today |
| Asks for a password on every start | the network service is missing, or no Polkit agent runs | `linmin-vpn install-service`; on Hyprland or Sway start a Polkit agent |
| "Wine is running without isolation" | bubblewrap missing or user namespaces forbidden | install `bubblewrap`. The VPN works meanwhile |
| It used to work and nothing above helps | the Wine side is broken | Settings → "Reset Radmin". It keeps your name and networks, and you can go back |
| "Friends can reach" lists something private | it listens on all addresses | Settings → Network → "Ports closed to friends" |
| No tray icon | the desktop has no tray (stock GNOME) | open the app again to get the window |

From a terminal, `linmin-vpn report > report.txt` writes the same report.

## ProtonDB notes

Linmin VPN runs beside the game, not inside its prefix. Proton needs no launch option
for it. For a LAN report, say what others need to know:

> Tested LAN over Radmin VPN with Linmin VPN (version …). Hosted on Linux: yes/no.
> Joined from Linux: yes/no. Found in the LAN list, or joined by address: … Windows
> friends connected: yes/no.

Points that come up:

- Games list servers by broadcast or multicast. Direct join by 26.x address avoids both.
- A game that binds to the first network card picks the wrong one. If it has a setting
  for the address or interface, choose the 26.x one.
- Games with their own online service (Steam P2P, dedicated servers) gain nothing from a
  LAN VPN.

Do not report a game as working because it should. Say what you tried.

## Being listed

### An issue for radmin-vpn-linux

> **A native front end built on this project**
>
> Thank you for radmin-vpn-linux. We maintain Linmin VPN, a native window, tray icon and
> command line that uses your runtime underneath, pinned by checksum and credited in the
> README. It replaces the Wine window and the password on every start.
>
> Would you link it in your README for people who want a graphical interface? A line like
> this would do:
>
> `[Linmin VPN](https://github.com/LinCastr/linmin-vpn): native Linux front end (GPL-3.0)`
>
> If you see something we should do differently with your work, tell us.

### AlternativeTo and similar directories

- **Name:** Linmin VPN
- **License, price, platform:** GPL-3.0, free, Linux
- **Alternative to:** Radmin VPN, LogMeIn Hamachi, ZeroTier
- **Tags:** virtual LAN, LAN gaming, VPN client, Wine
- **Description:** Native Linux client for Radmin VPN networks. Create and join the same
  networks as friends on Windows, chat, and host games. It runs the official Radmin VPN
  service, which is closed source, under Wine in a sandbox. A community project, not
  affiliated with Famatech.

## Post drafts

Read the rules of each community about own projects first, say that it is yours if it is,
and post once. Fill in what you tested; leave out what you did not.

### r/linux_gaming

> **Linmin VPN: play on Radmin VPN networks from Linux**
>
> Friends on Windows using Radmin VPN for LAN games? This lets you join them from
> Linux. It runs the official Radmin service under Wine in a sandbox and puts a native
> window and tray icon on top. No terminal, no password on every start.
>
> It opens the firewall for the VPN only, asks the router for a port, connects again after
> sleep, and has a check that says why a friend cannot reach your game.
>
> Good to know: Radmin itself is closed source and downloaded from its maker. The front
> end is GPL-3.0. It builds on radmin-vpn-linux by baptisterajaut. Not affiliated with
> Famatech.
>
> Tested with: …
>
> https://github.com/LinCastr/linmin-vpn

### r/SteamDeck

> **Radmin VPN networks on the Deck, without touching the read-only system**
>
> Linmin VPN installs into your home folder. A small network service goes to
> `/usr/local`. Set it up in desktop mode; it can start with the Deck.
>
> Tested on: Deck model …, SteamOS …, games …
>
> Guide: https://github.com/LinCastr/linmin-vpn/blob/main/docs/INSTALL.md#steam-deck

Post this one only after someone has tried it on a Deck.

### r/archlinux, r/Fedora, r/Ubuntu

> **Linmin VPN, a Radmin VPN front end, now has a package for …**
>
> What it installs: a Rust app, a D-Bus activated service with `CAP_NET_ADMIN` and
> `CAP_NET_RAW` that manages one interface, and Polkit rules. Wine and Radmin are
> downloaded on first use, pinned by checksum, and run in bubblewrap. Reviews of the
> service and the packaging are welcome: SECURITY.md and ARCHITECTURE.md are the place
> to start.
>
> https://github.com/LinCastr/linmin-vpn

### r/brasil, r/gamesEcultura, r/linuxbrasil

> **Linmin VPN: Radmin VPN no Linux, com janela nativa e em português**
>
> Para quem joga em LAN com amigos no Windows. Usa o serviço oficial do Radmin no Wine,
> isolado numa sandbox, com uma janela nativa por cima. Sem terminal e sem senha a cada
> vez. Abre o firewall só para a VPN e tem um teste que diz por que o amigo não consegue
> entrar no seu jogo.
>
> O Radmin em si é de código fechado e vem do site da Famatech; o Linmin é GPL-3.0 e não
> tem ligação com ela.
>
> Testei com: …
>
> https://github.com/LinCastr/linmin-vpn
