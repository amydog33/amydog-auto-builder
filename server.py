import http.server
import socketserver

PORT = 3000
class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"Xray Core Python-Go Patch Repository Running OK")

with socketserver.TCPServer(("", PORT), Handler) as httpd:
    httpd.serve_forever()
