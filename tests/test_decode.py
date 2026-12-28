import base64
import codecs
import gzip
import time
import unittest
import zlib

from tests.samples import encoded, fake_token
from wings_guard.decode import layers, strip_comments, token_accounts

SECRET = b'require("discord.js-selfbot-v13")'
ACCOUNT = 642000000000000000


class Layers(unittest.TestCase):
    def assert_visible(self, text):
        self.assertTrue(any(SECRET in layer for layer in layers(text)), text[:80])

    def test_base64(self):
        self.assert_visible(b'eval(atob("' + base64.b64encode(SECRET) + b'"))')

    def test_base64_five_times(self):
        data = SECRET
        for _ in range(5):
            data = base64.b64encode(data)
        self.assert_visible(b'x="' + data + b'"')

    def test_reversed_base64(self):
        self.assert_visible(b'x="' + base64.b64encode(SECRET + b'  ')[::-1] + b'"')

    def test_swapped_base64(self):
        self.assert_visible(b'x="' + base64.b64encode(SECRET).swapcase() + b'"')

    def test_hex(self):
        self.assert_visible(b'Buffer.from("' + SECRET.hex().encode() + b'","hex")')

    def test_escapes(self):
        self.assert_visible(b'"' + b''.join(b'\\x%02x' % c for c in SECRET) + b'"')
        self.assert_visible(b'"' + b''.join(b'\\u00%02x' % c for c in SECRET) + b'"')
        self.assert_visible(b'"' + b''.join(b'\\u{%02x}' % c for c in SECRET) + b'"')

    def test_character_codes(self):
        self.assert_visible(b'String.fromCharCode(' + b','.join(b'%d' % c for c in SECRET) + b')')

    def test_joined_strings(self):
        self.assert_visible(b'"require(\\"" + "x"; ' + SECRET[:15] + b'" + "' + SECRET[15:])

    def test_compressed(self):
        self.assert_visible(b'"' + base64.b64encode(zlib.compress(SECRET * 3)) + b'"')
        self.assert_visible(b'"' + base64.b64encode(gzip.compress(SECRET * 3)) + b'"')

    def test_reversed_text_and_rot13(self):
        self.assert_visible(SECRET[::-1] + b'.split("").reverse()')
        self.assert_visible(codecs.encode(SECRET.decode(), 'rot13').encode() + b' rot13')

    def test_bomb_is_limited(self):
        bomb = base64.b64encode(zlib.compress(b'a' * (100 << 20)))
        begin = time.monotonic()
        self.assertLessEqual(sum(map(len, layers(b'"' + bomb + b'"'))), 8 << 20)
        self.assertLess(time.monotonic() - begin, 10)


class Comments(unittest.TestCase):
    def test_removed(self):
        self.assertEqual(strip_comments(b'req/* a */uire // b\nx'), b'require \nx')

    def test_address_stays(self):
        self.assertEqual(strip_comments(b'a = "https://example.com"'), b'a = "https://example.com"')

    def test_open_comment_stays(self):
        self.assertEqual(strip_comments(b'a /* b'), b'a /* b')

    def test_a_million_open_comments_are_fast(self):
        begin = time.monotonic()
        strip_comments(b'/*' * 1_000_000)
        self.assertLess(time.monotonic() - begin, 3)


class Tokens(unittest.TestCase):
    def test_account_is_read(self):
        self.assertEqual(token_accounts(f'token = "{fake_token(ACCOUNT)}"'.encode()), {ACCOUNT})

    def test_hidden_token_is_found(self):
        text = f'atob("{encoded(fake_token(ACCOUNT))}")'.encode()
        self.assertEqual(set().union(*map(token_accounts, layers(text))), {ACCOUNT})

    def test_other_texts_are_not_tokens(self):
        self.assertEqual(token_accounts(b'MTIz.abc.def ' + b'M' * 24 + b'.abcdef.' + b'x' * 30), set())

    def test_account_from_the_future_is_not_real(self):
        self.assertEqual(token_accounts(fake_token(9_000_000_000_000_000_000).encode()), set())
