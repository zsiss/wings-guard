import json
import re

from wings_guard.findings import finding

NPM_SELFBOTS = {
    '@dank074/discord-video-stream', 'discord-self-bot', 'discord-selfbot', 'discord-selfbot-v13',
    'discord-user-bots', 'discord-user-bots-endcord', 'discord.js-self', 'discord.js-selfbot',
    'discord.js-selfbot-rpc', 'discord.js-selfbot-v11', 'discord.js-selfbot-v12', 'discord.js-selfbot-v13',
    'discord.js-selfbot-v14', 'discord.js-selfbot-youtsuho-v13', 'djs-selfbot-v13', 'eris-selfbot',
}
PIP_SELFBOTS = {
    'discord-py-self', 'discord-self', 'discord-selfbot', 'discord.py-self', 'discord.py-self-embed', 'discum',
    'selfcord', 'selfcord-py', 'selfcord.py',
}
NPM_LINK = re.compile(
    r'(?:npm:|github(?:\.com)?[:/][\w.-]{1,60}/|registry\.[\w.]{1,60}/)'
    r'((?:@[\w.-]{1,60}/)?[\w.-]{1,120}?)(?=@|/-/|\.git|#|$)', re.I)
NPM_FILES = ('package.json', 'package-lock.json', '.package-lock.json')
NPM_LOCKS = ('yarn.lock', 'pnpm-lock.yaml', 'bun.lock')
PIP_FILES = ('pyproject.toml', 'pipfile', 'pipfile.lock', 'poetry.lock', 'uv.lock', 'metadata', 'pkg-info')
NPM_TABLES = ('dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies', 'packages')


def _npm_names(data):
    try:
        body = json.loads(data)
    except (ValueError, RecursionError):
        return set()
    if not isinstance(body, dict):
        return set()
    names = {body['name'].lower()} if isinstance(body.get('name'), str) else set()
    for table in NPM_TABLES:
        entries = body.get(table)
        if not isinstance(entries, dict):
            continue
        for alias, value in entries.items():
            names.add(alias.rsplit('node_modules/', 1)[-1].lower())
            values = value.values() if isinstance(value, dict) else [value]
            for text in values:
                if isinstance(text, str):
                    names.update(name.lower() for name in NPM_LINK.findall(text[:500]))
    return names


def _mentioned(names, text, before, after):
    return {name for name in names if re.search(before + re.escape(name) + after, text)}


def selfbot_packages(path, data):
    name = path.rsplit('/', 1)[-1].lower()
    if name in NPM_FILES:
        return _npm_names(data) & NPM_SELFBOTS
    if name in NPM_LOCKS:
        text = data.decode('utf-8', 'replace').lower()
        return _mentioned(NPM_SELFBOTS, text, r'(?<![\w.@/-])', r'(?=@|/-/|:)')
    if name.startswith('requirements') or name in PIP_FILES:
        text = data.decode('utf-8', 'replace').lower()
        if name in ('metadata', 'pkg-info'):
            header = text.split('\n\n', 1)[0]
            text = '\n'.join(re.findall(r'^name:.*$', header, re.M))
        return _mentioned(PIP_SELFBOTS, text, r'(?<![\w.-])', r'(?![\w-]|\.\w)')
    return set()


def scan_manifest(path, data):
    return [library(name, path) for name in sorted(selfbot_packages(path, data))]


def scan_variables(text, where):
    names = set(re.findall(r'[@\w./-]+', text.lower())) & NPM_SELFBOTS
    names |= selfbot_packages('requirements.txt', text.encode())
    return [library(name, where) for name in sorted(names)]


def library(name, where):
    return finding('selfbot', 'certain', f'Self-bot library ({name})', where)
