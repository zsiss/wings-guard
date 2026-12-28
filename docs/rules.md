# Writing rules

The rules are written for [YARA](https://yara.readthedocs.io/en/stable/writingrules.html). Put your own `.yar` files in `/etc/wings-guard/rules` and run `sudo systemctl reload wings-guard`. They are added to the built-in ones and stay when you update.

If a rule has a mistake, the guard keeps the old rules and writes the reason to its log.

## Example

```yara
rule my_forbidden_panel {
  meta:
    category = "remote"
    level = "certain"
    scope = "source"
    reason = "Web file manager that is not allowed here"
    reference = "https://example.com"
  strings:
    $a = "createFileManager("
    $b = "allowShellAccess"
  condition:
    filesize < 5MB and all of them
}
```

| Field | Value |
| --- | --- |
| `category` | One of the categories in [Configuration](configuration.md#actions) |
| `level` | `certain`, `strong` or `hint` |
| `scope` | Where it counts, separated by commas |
| `reason` | Short text for people, shown in messages |
| `reference` | Optional. Where the evidence comes from |

| Scope | Matches |
| --- | --- |
| `source` | Texts of the user: code, settings, start command, variables |
| `package` | Files inside `node_modules`, `site-packages` and similar folders |
| `binary` | Programs, also the file behind a running process |
| `memory` | Memory of a running program |

A `certain` rule for `source` that matches in a package counts there as one suspicion.

## What makes a good rule

- Match what the code does, not how a file is called.
- Use `certain` only for evidence that a normal bot cannot have. Moderation bots ban members, delete channels, have a `nuke` command that cleans one channel, and keep lists of bad words.
- A word is not evidence. Ask for several technical strings that belong together.
- Memory also holds chat messages. A memory rule must not match a message about the program it looks for.
- Limit the file size and avoid patterns like `.*`, which are slow.

## Try it

```bash
wings-guard scan --rules /etc/wings-guard/rules /path/to/a/bot
wings-guard rules --rules /etc/wings-guard/rules
```

Try it on normal bots too, with their `node_modules`. They must stay `ok`.
