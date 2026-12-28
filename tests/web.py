import http.server
import json
import threading


class FakeWeb:
    def __init__(self, answers):
        self.calls = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self):
                size = int(self.headers.get('Content-Length') or 0)
                body = self.rfile.read(size)
                outer.calls.append((self.command, self.path, dict(self.headers), body))
                status, value, *headers = answers(self.command, self.path)
                self.send_response(status)
                for name, text in headers:
                    self.send_header(name, text)
                self.end_headers()
                if value is not None:
                    self.wfile.write(value if isinstance(value, bytes) else json.dumps(value).encode())

            do_GET = do_POST = answer

            def log_message(self, *_):
                pass

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.url = f'http://127.0.0.1:{self.server.server_port}'
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
