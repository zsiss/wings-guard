import base64
import binascii
import re
import time
import zlib

DECODE_MAX = 2 << 20
LAYERS_MAX = 8 << 20
DEPTH_MAX = 5
DISCORD_EPOCH = 1420070400000
SAMPLE_ACCOUNTS = {198622483471925248}

TOKEN = re.compile(rb'(?<![\w-])([MNO][\w-]{22,28})\.[\w-]{6}\.[\w-]{27,45}(?![\w-])')
ESCAPE = re.compile(rb'\\x([0-9a-fA-F]{2})|\\u00([0-9a-fA-F]{2})|\\u\{0{0,4}([0-9a-fA-F]{2})\}')
JOINED = re.compile(rb'''(["'`])[ \t\r\n]{0,200}(?:\+|\\?\r?\n)[ \t\r\n]{0,200}(["'`])''')
CODES = re.compile(rb'(?:\b(?:0x[0-9a-fA-F]{2}|\d{1,3})\s{0,20},\s{0,20}){15,}(?:0x[0-9a-fA-F]{2}|\d{1,3})')
NUMBER = re.compile(rb'0x[0-9a-fA-F]{2}|\d+')
BLOB = re.compile(rb'[A-Za-z0-9+/_-]{16,}={0,2}')
HEX = re.compile(rb'[0-9a-fA-F]+')
LINE_COMMENT = re.compile(rb'(?<![:\w"\'])//[^\n]*|(?m:^|(?<=\s))#[^\n"\']*(?=\n)')

UPPER = b'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
LOWER = b'abcdefghijklmnopqrstuvwxyz'
SWAPPED = bytes.maketrans(LOWER + UPPER, UPPER + LOWER)
ROT13 = bytes.maketrans(UPPER + LOWER, UPPER[13:] + UPPER[:13] + LOWER[13:] + LOWER[:13])
PLAIN = bytes([9, 10, 13, *range(32, 127)])


def token_accounts(data):
    accounts = set()
    for part in TOKEN.findall(data):
        try:
            number = int(base64.urlsafe_b64decode(part + b'=' * (-len(part) % 4)).decode('ascii'))
        except (ValueError, binascii.Error):
            continue
        created = ((number >> 22) + DISCORD_EPOCH) / 1000
        if number > 10 ** 16 and created < time.time() and number not in SAMPLE_ACCOUNTS:
            accounts.add(number)
    return accounts


def strip_comments(text):
    parts, position = [], 0
    while True:
        start = text.find(b'/*', position)
        end = text.find(b'*/', start + 2) if start >= 0 else -1
        if end < 0:
            parts.append(text[position:])
            break
        parts.append(text[position:start])
        position = end + 2
    return LINE_COMMENT.sub(b'', b''.join(parts))


def _is_readable(data):
    head = data[:400]
    return len(head) >= 6 and len(head.translate(None, PLAIN)) <= len(head) * 0.08


def _decompress(data):
    for window in (15, -15, 31):
        try:
            return zlib.decompressobj(window).decompress(data, LAYERS_MAX)
        except zlib.error:
            pass
    return b''


def _candidates(raw):
    if len(raw) % 2 == 0 and HEX.fullmatch(raw):
        yield bytes.fromhex(raw.decode())
    body = raw.rstrip(b'=').replace(b'-', b'+').replace(b'_', b'/')
    if len(body) % 4 != 1:
        for variant in (body, body.translate(SWAPPED), body[::-1]):
            yield binascii.a2b_base64(variant + b'=' * (-len(variant) % 4))


def _decode_blobs(text):
    decoded, total = [], 0
    for raw in BLOB.findall(text):
        for data in _candidates(raw):
            if not _is_readable(data):
                packed = data[:1] in (b'\x78', b'\x1f') and len(data) > 20
                data = _decompress(data) if packed else b''
            if data:
                decoded.append(data)
                total += len(data)
                break
        if total > LAYERS_MAX:
            break
    return b'\n'.join(decoded)[:LAYERS_MAX]


def _character_codes(text):
    for match in CODES.findall(text):
        numbers = [int(n, 16) if n.startswith(b'0x') else int(n) for n in NUMBER.findall(match)]
        if all(n < 256 for n in numbers):
            yield bytes(numbers)


def layers(text):
    total = 0
    waiting = [(text, 0)]
    while waiting:
        data, depth = waiting.pop()
        plain = data
        if b'\\x' in data or b'\\u' in data:
            plain = ESCAPE.sub(lambda m: bytes([int(m[1] or m[2] or m[3], 16)]), data)
        plain = JOINED.sub(lambda m: b'' if m[1] == m[2] else m[0], plain)

        found = [plain] if plain != data else []
        found += _character_codes(plain)
        found.append(_decode_blobs(plain))
        if depth == 0:
            if b'reverse()' in plain or b'[::-1]' in plain:
                found.append(plain[::-1])
            if b'rot' in plain.lower():
                found.append(plain.translate(ROT13))

        for layer in found:
            if len(layer) < 8 or total + len(layer) > LAYERS_MAX:
                continue
            total += len(layer)
            yield layer
            if depth < DEPTH_MAX and layer is not plain:
                waiting.append((layer, depth + 1))
