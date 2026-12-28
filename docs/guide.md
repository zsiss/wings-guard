# Guide

This takes about ten minutes. You need root on the machine where Wings runs, and an administrator account on your panel. If you have several nodes, repeat steps 3 to 6 on each one.

## 1. Create a key for the guard

The guard asks your panel who owns a server. That way it leaves your own servers alone, and it can suspend a server if you want that.

1. Open your panel and go to the admin area.
2. Choose **Application API**, then **Create New**.
3. Set **Servers** to **Read & Write** and **Users** to **Read**. Leave everything else on **None**. If the guard should never suspend, **Read** is enough for servers.
4. Write a description, for example `Wings Guard`, and create it.
5. Copy the key. It starts with `ptla_`.

## 2. Create a webhook in Discord

1. Open the settings of the channel that should get the messages. A private channel is best.
2. Go to **Integrations**, **Webhooks**, **New Webhook**.
3. Press **Copy Webhook URL**.

Anyone with this address can write in the channel, so keep it private.

## 3. Install

On the node:

```bash
curl -fsSL https://raw.githubusercontent.com/zsiss/wings-guard/main/install.sh | sudo sh
```

If you want to read the script before you run it:

```bash
git clone https://github.com/zsiss/wings-guard.git
sudo sh wings-guard/install.sh
```

## 4. Answer the questions

The installer asks for the address of the panel, the key and the webhook, and tests each one. What you paste for the key and the webhook is not shown on the screen.

Then it asks two things:

- **Stop servers that break the rules now?** Say `no` the first time. You will be told what would be stopped, and nothing happens to the servers.
- **Also suspend at once when the proof is certain?** This is for stealers, phishing, attacks and miners. It does nothing while the guard only watches.

To change an answer later, run `sudo wings-guard setup` again. Enter keeps the old value.

## 5. Check that it works

```bash
sudo wings-guard doctor --send
```

Every line should start with `ok`. Then look at all servers once. This stops nothing:

```bash
sudo wings-guard check
```

`ok` means nothing was found. `suspicious` means you would get a message. `BREAKS THE RULES` means the server would be stopped, and the lines below say why.

## 6. Switch it on

Let it watch for a few days and read the messages. If a server is reported that you want to keep, accept that category for it:

```bash
sudo wings-guard allow <uuid> vpn
```

When you agree with the rest, run `sudo wings-guard setup` and answer `yes` to stopping servers.

## Change the messages

Open `/etc/wings-guard/config.json` and add a `messages` part. This example changes the title, color and text of one message, and mentions your staff:

```json
{
  "messages": {
    "name": "Node watch",
    "mention_role": "123456789012345678",
    "suspended": {
      "title": "{server} was suspended",
      "color": "#8E2DA8",
      "text": "{reason}\nFound in {where}\n{link}",
      "mention": true
    },
    "alert": {
      "send": false
    }
  }
}
```

Add it next to the settings that are already there, then run `sudo systemctl reload wings-guard`. All options are in [Configuration](configuration.md#messages).

## Update

Run the command from step 3 again. Your settings, rules and history are kept.

## Problems

| What you see | What to do |
| --- | --- |
| `The key is wrong` | Copy the key again. It must be an Application API key, not one from your account page. |
| `The key may not read servers and users` | Create a new key with the rights from step 1. |
| `Wings did not answer` in `doctor` | Check that Wings runs: `systemctl status wings` |
| Messages say it could not suspend, `403` | The key has only **Read** for servers. Create one with **Read & Write**. |
| It stopped a server that is fine | Use `wings-guard allow`, start the server, and [tell us](https://github.com/zsiss/wings-guard/issues). |
| Your own server is reported | It belongs to an account that is not an administrator. Add its UUID to `immune.servers`. |
| Anything else | `journalctl -u wings-guard -n 100` shows the log. |

## Remove

```bash
sudo sh /opt/wings-guard/uninstall.sh
```

Add `--all` to remove the settings and the history too.
