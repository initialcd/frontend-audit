from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading, time
class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        body = b'<html><body><script src="/static/a.js"></script>hi</body></html>' if self.path=='/' else b'var x=1;'
        ct = 'text/html' if self.path=='/' else 'application/javascript'
        self.send_response(200); self.send_header('Content-Type', ct)
        self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
srv = ThreadingHTTPServer(('127.0.0.1', 8899), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
print('夹具站点已起 8899', flush=True)
time.sleep(120)
