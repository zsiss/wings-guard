import os

import yaml

from wings_guard.findings import clean
from wings_guard.web import request


class WingsError(Exception):
    pass


def _secret(value):
    value = str(value or '')
    if value.startswith('file://'):
        with open(value.removeprefix('file://'), encoding='utf-8') as file:
            return file.read().strip()
    return os.path.expandvars(value)


class Wings:
    def __init__(self, path):
        try:
            with open(path, encoding='utf-8') as file:
                config = yaml.safe_load(file)
            api = config.get('api') or {}
            system = config.get('system') or {}
            self._token = _secret(config.get('token'))
        except (OSError, UnicodeDecodeError, yaml.YAMLError, AttributeError) as error:
            raise WingsError(f'{path} could not be read ({type(error).__name__})') from None
        if not self._token:
            raise WingsError(f'{path} has no token')
        host = str(api.get('host') or '0.0.0.0')
        host = {'0.0.0.0': '127.0.0.1', '::': '[::1]'}.get(host, f'[{host}]' if ':' in host else host)
        scheme = 'https' if (api.get('ssl') or {}).get('enabled') else 'http'
        self.address = f'{scheme}://{host}:{api.get("port") or 8080}'
        self.volumes = system.get('data') or '/var/lib/pterodactyl/volumes'

    def _call(self, path, body=None, parse=True):
        headers = {'Authorization': f'Bearer {self._token}'}
        return request(self.address + path, headers, body, local=True, parse=parse)

    def servers(self):
        servers = {}
        for item in self._call('/api/servers') or []:
            settings = item['configuration']
            servers[settings['uuid']] = {
                'name': clean((settings.get('meta') or {}).get('name') or settings['uuid'][:8], 191),
                'suspended': bool(item.get('is_suspended')),
            }
        return servers

    def kill(self, uuid):
        self._call(f'/api/servers/{uuid}/power', {'action': 'kill'}, parse=False)
