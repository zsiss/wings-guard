# Wings Guard

Finds and stops abuse on a [Pterodactyl](https://pterodactyl.io) Wings node: crypto miners, proxies, VPNs, DDoS tools, Discord self-bots, nuke bots, token stealers and more.

It runs on the node, next to Wings, and nothing is installed inside the servers of your users. When a server breaks the rules, the guard stops it through Wings, so the panel shows it as offline. If the user starts it again, it is stopped again, usually within seconds.

A new installation only watches. Nothing is stopped until you say so.

## What it finds

| Category | Examples |
| --- | --- |
| `mining` | XMRig and its copies, other miners, Stratum pool code |
| `proxy` | Xray, sing-box, Hysteria, Shadowsocks, SOCKS and HTTP proxies written by hand |
| `vpn` | WireGuard, OpenVPN, Tailscale, ZeroTier |
| `tunnel` | cloudflared, ngrok, frp, chisel |
| `ddos` | flood scripts, attack toolkits, packet floods while they happen |
| `scanner` | masscan, zmap, nmap, password guessing |
| `selfbot` | self-bot libraries, user account tokens, clients that act as the Discord app |
| `nuke`, `raid` | nuke bots, token joiners, webhook spammers |
| `stealer`, `phishing` | token grabbers, fake Discord login pages |
| `remote`, `vps` | reverse shells, web terminals, VPS emulation with PRoot |
| `evasion` | packed programs, files made to break the scanner |

Renaming a file does not help against it. The guard looks at four things:

- **Files**, including code hidden in base64, hex, escapes or compressed text, and code inside zip archives.
- **Programs that run**, also when their file was deleted or renamed after the start.
- **Memory** of the running programs, where hidden code has to become readable.
- **Network**: it asks every open port to act as a proxy, and it notices packet floods.

[How it works](docs/how-it-works.md) explains each step and what can still get past it.

## Requirements

- A Linux node with Wings, Docker and systemd
- Python 3.10 or newer, for example Ubuntu 22.04 or Debian 12
- `yara-python` and `PyYAML`, which the installer adds for you

## Install

Run this on the node:

```bash
curl -fsSL https://raw.githubusercontent.com/zsiss/wings-guard/main/install.sh | sudo sh
```

It installs the guard and asks for your panel, a Discord webhook and what to do. Each answer is tested before it is saved. The [Guide](docs/guide.md) shows every step, with the panel key and the webhook.

Then test it and look at your servers once. This stops nothing:

```bash
sudo wings-guard doctor --send
sudo wings-guard check
```

Let it watch for a few days. When you agree with what it reports, run `sudo wings-guard setup` again and let it stop servers.

## Messages and suspension

The guard sends its messages to a Discord channel, and as signed JSON to an address of your own if you want. Titles, colors, texts, fields, name, picture and mentions can be changed, and each message can be switched off.

With a panel key it can also suspend. By default that happens only for stealers, phishing, attacks and miners, and only when the proof is `certain`. You choose the categories, or a number of stops after which a server is suspended.

All settings are described in [Configuration](docs/configuration.md).

## Commands

| Command | What it does |
| --- | --- |
| `wings-guard setup` | Asks for the settings again, tests them and starts the service. |
| `wings-guard check [uuid]` | Looks once at every server, or at one. Stops nothing. |
| `wings-guard scan <path>` | Scans a folder or file. Works on any computer, without Wings. |
| `wings-guard history` | Shows what happened lately. |
| `wings-guard allow <uuid> <category>` | Accepts a category on one server, for example a VPN you agreed to. |
| `wings-guard disallow <uuid> <category>` | Takes that back. |
| `wings-guard allowed` | Shows everything you accepted. |
| `wings-guard rules` | Lists the rules. |
| `wings-guard doctor` | Tests the settings, Docker, Wings, the panel and, with `--send`, the messages. |
| `journalctl -u wings-guard -f` | Shows the log while it runs. |

Most commands take `--json`. `check` and `scan` end with exit code 1 when something breaks the rules.

## How it decides

Every rule has a level:

- `certain`: this alone is enough.
- `strong`: a suspicion. One gives you a message, two different ones of the same category are enough.
- `hint`: never does anything alone, it is only shown next to other findings.

Normal bots contain words like "nuke", "xmrig" or "free nitro", in moderation commands and word filters for example. A `certain` rule therefore needs evidence that such a bot does not have. If the guard is still wrong about a server, use `allow` and please [report it](https://github.com/zsiss/wings-guard/issues).

## Privacy

The guard reads the files and memory of your users' servers, so tell them in your terms of service. It keeps and sends only the category, the reason, the file name, and the name and owner of the server. File contents and tokens are never stored, logged or sent.

If you set a Discord bot token, the guard asks Discord whether an account ID found inside a token belongs to a person or a bot. Only the ID is sent. The token that was found is never used.

## Update and remove

Run the install command again to update. Your settings, rules and history are kept.

`sudo sh /opt/wings-guard/uninstall.sh` removes the guard, and with `--all` also its settings and history.

## More

- [Guide](docs/guide.md)
- [Configuration](docs/configuration.md)
- [How it works](docs/how-it-works.md)
- [Writing rules](docs/rules.md)
- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)

Built for [StackDB](https://stackdb.eu), free hosting for Discord bots. This project is not affiliated with Pterodactyl or Discord.

[MIT License](LICENSE)
