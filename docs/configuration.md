# Configuration

`sudo wings-guard setup` asks for the most important settings. Everything else is changed by hand.

The settings are in `/etc/wings-guard/config.json`. Everything is optional, and a setting you leave out keeps its default. A mistake in the file is explained when the guard starts, and `wings-guard doctor` finds it earlier.

After a change:

```bash
sudo systemctl reload wings-guard
```

If the new file has a mistake, the guard keeps running with the old settings and writes the reason to its log.

The file holds keys, so only root should be able to read it: `chmod 600 /etc/wings-guard/config.json`.

## All settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `enforce` | `false` | `true` stops servers. `false` only tells you what would be stopped. |
| `actions` | all `"stop"` | What to do for each category: `"stop"`, `"alert"` or `"ignore"`. |
| `immune.admins` | `true` | Leaves servers of panel administrators alone. Needs `panel`. |
| `immune.users` | `[]` | Panel user IDs whose servers are left alone. Needs `panel`. |
| `immune.servers` | `[]` | Full UUIDs of servers that are left alone. |
| `suspend.at_once` | `stealer`, `phishing`, `ddos`, `mining` | Categories that suspend a server at once, when the proof is certain. `[]` never does. |
| `suspend.after_stops` | `0` | Suspends a server after this many stops in 24 hours, for any category. `0` never does. |
| `panel.url` | `""` | Address of your panel. |
| `panel.key` | `""` | Application API key of your panel. |
| `discord.webhook` | `""` | Channel webhook for the messages. |
| `discord.bot_token` | `""` | Token of any bot of yours. Used to tell user accounts from bots. |
| `webhook.url` | `""` | Your own address that receives every event as JSON. |
| `webhook.secret` | `""` | Signs those events. |
| `messages` | see below | Look and content of the Discord messages. |
| `probe_ports` | `true` | Tests whether open ports are proxies. |
| `limits.parallel_checks` | `2` | Heavy checks at the same time. |
| `limits.files_every_seconds` | `240` | Time between two looks at the files of a server. |
| `limits.live_every_seconds` | `600` | Time between two looks at memory and ports, after the first minutes. |
| `limits.flood_packets_per_second` | `10000` | Outgoing packets that count as a flood after 8 seconds. |
| `paths.wings_config` | `/etc/pterodactyl/config.yml` | Settings of Wings. The guard reads the address, the token and the folder of the servers from it. |
| `paths.docker_socket` | `/var/run/docker.sock` | Socket of Docker. |
| `paths.rules` | `/etc/wings-guard/rules` | Folder with your own rules. |
| `paths.state` | `/var/lib/wings-guard` | Folder for history and state. The service can only write to the default one. |

## Actions

This allows VPNs and tunnels, only reports VPS emulation, and stops everything else:

```json
{
  "enforce": true,
  "actions": {
    "vpn": "ignore",
    "tunnel": "ignore",
    "vps": "alert"
  }
}
```

The categories are `stealer`, `phishing`, `ddos`, `mining`, `nuke`, `raid`, `selfbot`, `scanner`, `proxy`, `vpn`, `tunnel`, `remote`, `vps` and `evasion`.

For one server only, use the command instead:

```bash
sudo wings-guard allow 1a7ce997-259b-452e-8b4e-cecc464142ca vpn
```

Only that category is accepted. The server is still stopped for anything else.

## Suspension

A stopped server can be started again by its owner. A suspended one stays off until you unsuspend it in the panel.

```json
{
  "suspend": {
    "at_once": ["stealer", "phishing", "ddos", "mining"],
    "after_stops": 5
  }
}
```

`at_once` needs a finding of the level `certain`. Several suspicions together can stop a server, but they never suspend it at once. The guard suspends only when `enforce` is `true`, `panel` is set, and the action of the category is `"stop"`.

If the panel refuses, the server is still stopped, and the message says that it could not be suspended.

## Panel

Create a key in the admin area under Application API:

- Servers: Read & Write, or only Read if the guard should never suspend
- Users: Read
- everything else: None

The guard reads the list of servers every five minutes and asks again about the owner right before it stops a server. If the panel does not answer, the last known list is used. A server whose owner is not known yet is not checked.

Without a panel the guard works too, but it cannot know who owns a server. Only `immune.servers` protects your own servers then.

## Discord

For messages in a channel, open the channel settings, go to Integrations, create a webhook and copy its address into `discord.webhook`.

`discord.bot_token` is separate. Discord tokens contain the ID of their account, and with a bot token the guard can ask Discord whether that account is a person. Without it, self-bots are still found by their code, their libraries and their memory, but a lone user token in a file is not.

## Messages

Everything about the Discord messages can be changed in `messages`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `name` | name of the webhook | Name shown above the message. |
| `avatar` | picture of the webhook | Address of a picture, with `https://`. |
| `footer` | none | Small text at the bottom, for example the name of the node. |
| `mention_role` | none | ID of the role to mention. |
| `fields` | `["server", "owner", "category", "stops"]` | Which fields are shown, in this order. |

Each kind of message has its own part: `stopped`, `suspended`, `would_stop`, `alert` and `failed`.

| Setting | Default | Meaning |
| --- | --- | --- |
| `send` | `true` | `false` switches this message off. |
| `mention` | `false` | Mentions the role. |
| `title` | depends | Title of the message. |
| `color` | depends | Color, like `#C0392B`. |
| `text` | `{findings}` | Text of the message. Markdown works, and `\n` starts a new line. |

These words are replaced in `title` and `text`:

| Word | Becomes |
| --- | --- |
| `{server}`, `{uuid}` | Name and UUID of the server |
| `{owner}`, `{owner_id}` | Name and ID of the owner in the panel |
| `{category}` | What was found, for example "Crypto miner" |
| `{reason}`, `{where}` | The most important reason, and the file, program or port |
| `{findings}` | All reasons, at most six |
| `{stops}` | Stops in the last 24 hours |
| `{problem}` | What went wrong, for example with a suspension |
| `{link}` | Address of the server in the admin area |

```json
{
  "messages": {
    "footer": "Node 1",
    "fields": ["owner", "stops"],
    "stopped": {
      "title": "{server} was stopped",
      "text": "{category}: {reason}\n{link}"
    },
    "would_stop": {
      "send": false
    }
  }
}
```

A switched off message still reaches your own webhook and the history.

## Your own webhook

Every event is sent with `POST` as JSON:

```json
{
  "version": 1,
  "id": "1766650000000-1a2b3c4d",
  "at": 1766650000,
  "action": "stopped",
  "server": { "uuid": "1a7ce997-259b-452e-8b4e-cecc464142ca", "name": "My bot", "link": null },
  "owner": { "id": 12, "username": "someone" },
  "category": "proxy",
  "findings": [
    { "category": "proxy", "level": "certain", "reason": "SOCKS5 proxy", "where": "port 1080" }
  ],
  "stops_today": 1,
  "problem": ""
}
```

| Action | Meaning |
| --- | --- |
| `stopped` | The server was stopped. |
| `suspended` | It was stopped and suspended. |
| `would_stop` | It would be stopped if `enforce` was `true`. Sent once a day for the same reason. |
| `alert` | A suspicion, the server is still running. Sent once a day for the same reason. |
| `failed` | Wings did not stop it. The guard tries again every minute. |
| `test` | Sent by `wings-guard doctor --send`. |

`owner` and `server.link` are `null` without a panel. Any answer from 200 to 299 counts as received. Otherwise the event is sent again for up to three days, so use `id` to skip one you already have.

With `webhook.secret` every request has the header `X-Guard-Signature: sha256=<hex>`, the HMAC-SHA256 of the body. Compare it before you trust the event:

```js
const { createHmac, timingSafeEqual } = require("node:crypto");

function isFromGuard(body, header, secret) {
  const expected = Buffer.from("sha256=" + createHmac("sha256", secret).update(body).digest("hex"));
  const received = Buffer.from(header || "");
  return expected.length === received.length && timingSafeEqual(expected, received);
}
```
