import http.client
import json
import re
import socket

UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
SERVER_FILTER = '/containers/json?filters=%7B%22label%22%3A%5B%22ContainerType%3Dserver_process%22%5D%7D'


class _Socket(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__('localhost', timeout=10)
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


class Docker:
    def __init__(self, path='/var/run/docker.sock'):
        self.path = path

    def _get(self, address):
        link = _Socket(self.path)
        try:
            link.request('GET', address)
            answer = link.getresponse()
            body = answer.read()
        except http.client.HTTPException as error:
            raise OSError(f'Docker: {error}') from None
        finally:
            link.close()
        if answer.status == 404:
            return None
        if answer.status != 200:
            raise OSError(f'Docker answered {answer.status}')
        return json.loads(body)

    def running(self):
        servers = {}
        for item in self._get(SERVER_FILTER) or []:
            name = item['Names'][0].lstrip('/') if item.get('Names') else ''
            if UUID.fullmatch(name) and item['State'] == 'running':
                servers[name] = item['Id']
        return servers

    def inspect(self, uuid):
        body = self._get(f'/containers/{uuid}/json')
        if not body or not body['State']['Running']:
            return None
        settings = body['NetworkSettings']
        networks = (settings.get('Networks') or {}).values()
        return {
            'id': body['Id'],
            'pid': body['State']['Pid'],
            'started': body['State']['StartedAt'],
            'env': body['Config'].get('Env') or [],
            'ip': next((network['IPAddress'] for network in networks if network.get('IPAddress')), ''),
            'ports': {
                int(port.split('/')[0]) for port, bound in (settings.get('Ports') or {}).items()
                if bound and port.endswith('/tcp')
            },
        }
