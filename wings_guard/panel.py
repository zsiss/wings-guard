import urllib.parse

from wings_guard.findings import clean
from wings_guard.web import request

PAGES_MAX = 500


class Panel:
    def __init__(self, url, key):
        self.url = url.rstrip('/')
        self._headers = {'Authorization': f'Bearer {key}'}

    def _call(self, path, method=None, parse=True):
        return request(f'{self.url}/api/application{path}', self._headers, method=method, timeout=20, parse=parse)

    @staticmethod
    def _server(item):
        attributes = item['attributes']
        related = (attributes.get('relationships') or {}).get('user') or {}
        user = related.get('attributes') or {}
        return {
            'panel_id': attributes['id'],
            'name': clean(attributes['name'], 191),
            'owner': attributes['user'],
            'username': clean(user.get('username') or '', 191),
            'admin': bool(user.get('root_admin')),
        }

    def servers(self):
        servers = {}
        for page in range(1, PAGES_MAX + 1):
            body = self._call(f'/servers?include=user&per_page=100&page={page}')
            for item in body['data']:
                servers[item['attributes']['uuid']] = self._server(item)
            if page >= body['meta']['pagination']['total_pages']:
                break
        return servers

    def server(self, uuid):
        query = urllib.parse.urlencode({'include': 'user', 'filter[uuid]': uuid})
        for item in self._call(f'/servers?{query}')['data']:
            if item['attributes']['uuid'] == uuid:
                return self._server(item)
        return None

    def suspend(self, panel_id):
        self._call(f'/servers/{int(panel_id)}/suspend', method='POST', parse=False)
