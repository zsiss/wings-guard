import json
import ssl
import urllib.error
import urllib.request

ANSWER_MAX = 32 << 20


class WebError(Exception):
    def __init__(self, text, status=None):
        super().__init__(text)
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def request(url, headers=None, body=None, method=None, timeout=15, local=False, parse=True):
    headers = {'Accept': 'application/json', 'User-Agent': 'wings-guard', **(headers or {})}
    if body is not None and not isinstance(body, bytes):
        body = json.dumps(body).encode()
    if body is not None:
        headers.setdefault('Content-Type', 'application/json')
    context = ssl._create_unverified_context() if local else ssl.create_default_context()
    handlers = [_NoRedirect, urllib.request.HTTPSHandler(context=context)]
    if local:
        handlers.append(urllib.request.ProxyHandler({}))
    try:
        opener = urllib.request.build_opener(*handlers)
        call = urllib.request.Request(url, data=body, headers=headers, method=method)
        with opener.open(call, timeout=timeout) as answer:
            data = answer.read(ANSWER_MAX)
    except urllib.error.HTTPError as error:
        error.close()
        raise WebError(f'answered {error.code}', error.code) from None
    except (OSError, ValueError) as error:
        reason = getattr(error, 'reason', error)
        raise WebError(f'did not answer ({type(reason).__name__})') from None
    if not data or not parse:
        return None
    try:
        return json.loads(data)
    except ValueError:
        raise WebError('did not answer with JSON') from None
