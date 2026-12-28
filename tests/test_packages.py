import json
import unittest

from wings_guard.packages import scan_manifest, scan_variables


def names(path, text):
    return [item['reason'] for item in scan_manifest(path, text.encode())]


class Manifests(unittest.TestCase):
    def assert_found(self, path, text):
        self.assertEqual(len(names(path, text)), 1, text)

    def test_npm(self):
        self.assert_found('package.json', '{"dependencies": {"discord.js-selfbot-v13": "^3"}}')

    def test_npm_alias(self):
        for target in ('npm:discord.js-selfbot-v13@^3', 'github:someone/discord.js-selfbot-v13#main',
                       'https://registry.npmjs.org/discord.js-selfbot-v13/-/discord.js-selfbot-v13-3.0.0.tgz'):
            self.assert_found('package.json', json.dumps({'dependencies': {'my-utils': target}}))

    def test_npm_lock(self):
        lock = {'packages': {'node_modules/a/node_modules/discord.js-selfbot-v13': {'version': '3.0.0'}}}
        self.assert_found('package-lock.json', json.dumps(lock))
        self.assert_found('yarn.lock', '"x@npm:discord.js-selfbot-v13@^3":\n  version "3"\n')

    def test_pip(self):
        self.assert_found('requirements.txt', 'requests\ndiscord.py-self==2.0.1\n')
        self.assert_found('site-packages/x.dist-info/METADATA', 'Metadata-Version: 2.1\nName: discum\n\ntext')

    def test_normal_libraries(self):
        self.assertEqual(names('package.json', '{"dependencies": {"discord.js": "^14", "eris": "^0.17"}}'), [])
        self.assertEqual(names('requirements.txt', 'discord.py==2.4.0\npy-cord\nnextcord\n'), [])
        self.assertEqual(names('x/METADATA', 'Name: safe\n\nBetter than discord.py-self'), [])

    def test_broken_manifests(self):
        for text in ('', '[]', '{', '{"dependencies": 5, "name": 7}', '[' * 100000, '{"packages": {"a": null}}'):
            self.assertEqual(names('package.json', text), [])

    def test_long_values_are_fast(self):
        self.assertEqual(names('package.json', json.dumps({'dependencies': {'a': 'registry.' * 200_000}})), [])

    def test_variables(self):
        self.assertEqual(len(scan_variables('NODE_PACKAGES=discord.js-selfbot-v13 ws', 'x')), 1)
        self.assertEqual(len(scan_variables('PY_PACKAGES=discord.py-self', 'x')), 1)
        self.assertEqual(scan_variables('NODE_PACKAGES=discord.js ws', 'x'), [])
