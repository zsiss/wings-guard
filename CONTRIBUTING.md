# Contributing

Reports of wrong stops are the most useful ones. Please include the output of `wings-guard check <uuid>` and, if it is public, the project that was stopped. Remove tokens and names first.

## Tests

```bash
pip install yara-python PyYAML
python3 -m unittest
```

The tests need Linux and finish in less than a minute.

There is also a full trial with real containers, a fake Wings and a fake panel. It needs root, Docker and an image with Node.js, and it touches only containers it started itself:

```bash
sudo python3 -m tests.e2e
```

## Changes

- A new rule needs an example in `tests/samples.py`, and `NORMAL` must stay clean.
- Never add real tokens, addresses or malware. Write a short example that shows the pattern and does nothing useful.
- The code has no comments. Use clear names, and explain ideas in `docs`.
