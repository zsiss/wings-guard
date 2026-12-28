# How it works

The guard asks Docker every three seconds which servers run. A server that started is checked at once, and then again and again while it runs.

| Check | When |
| --- | --- |
| New programs and packet floods | every 3 seconds |
| Files and variables | at the start, then every 4 minutes |
| Memory, temporary folders and ports | after 6, 25 and 80 seconds, then every 10 minutes |

A server that was stopped before is checked first and more often after its next start.

## Files

Every file is matched against the [YARA](https://virustotal.github.io/yara/) rules in `wings_guard/rules`. Before that, texts are unpacked: escapes, joined strings, base64, hex, character codes and compressed parts, up to five times inside each other. Comments put in the middle of code are removed, and long files are also read in small parts, so a short script between a lot of other text is still a suspicion.

- Lists of packages are read for self-bot libraries, also behind an alias like `"my-utils": "npm:..."`.
- Code inside `node_modules` or `site-packages` counts less than the code of the user, because big libraries contain a lot.
- Transcripts, logs and data files hold what people said. What is found there is only a suspicion.
- Only files that changed are read again.

Links are never followed, so a file inside a server cannot lead the guard to the files of the node.

## Programs

The guard reads the file behind every process through `/proc`, so it does not matter if the file was deleted, renamed or exists only in memory. A program that replaces itself with another one is checked again.

The start command and the variables of the server are read like files.

## Memory

Code that was hidden has to become readable before it runs. The guard reads the memory that a program uses, without pausing it, and matches it against the memory rules. It also looks for Discord tokens there. When the only account a bot works with is the account of a person, it is a self-bot, wherever the token came from.

## Network

Every open TCP port is asked to do what only a proxy does: a SOCKS5 and SOCKS4 greeting, a `CONNECT` request to `one.one.one.one`, checked by the certificate behind it, and a request for `example.com`. Normal web servers do not answer these like a proxy does. Set `probe_ports` to `false` if you do not want this.

Many unanswered connections at the same time, and a lot of outgoing packets with few coming back, count as an attack.

## Stopping

Right before a stop, the guard asks the panel again who owns the server. Then it sends `kill` to Wings, waits until the container is gone, and tries up to three times. Because Wings does it, the server is not started again by crash detection.

## Protection of the guard itself

The guard reads files made by people who may want to break it.

- Heavy checks run in separate processes with a time limit. A file that crashes the scanner cannot stop the guard. It is skipped, reported as `evasion`, and the other files are still checked.
- Archives and compressed texts are limited in size.
- Names chosen by users are cleaned before they reach the log or Discord, and messages cannot mention anyone.
- The service can only write to its own folder and has only the rights it needs.
- Redirects are not followed, so keys are not sent to another address.

## What can still get past it

No scanner finds everything, and these rules are public.

- Code that is encrypted by a method the guard does not know is visible only in memory.
- A service that works only over UDP, or that starts working days later, is seen by its files, programs and memory, not by the port test.
- A program that nobody has written a rule for is found only if it acts like a proxy or an attack.
- Folders you mount into servers yourself are not scanned.
- A server in host network mode is checked without the network part.

You can keep [your own rules](rules.md) private on the node. Limits for processor and memory in the panel, and a firewall, are still a good idea.

## What it costs

The service is limited to 80% of one processor core and 1.5 GB of memory. The first look at a server with many packages takes a few seconds, later ones much less, because unchanged files are skipped.
