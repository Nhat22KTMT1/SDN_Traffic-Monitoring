import http.server, os

os.chdir(os.path.expanduser('~'))

class Handler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header('Access-Control-Allow-Origin', '*')
        super().end_headers()
    def log_message(self, *args):
        pass  # tắt log

print("Dashboard chay tai: http://127.0.0.1:9090/dashboard.html")
http.server.HTTPServer(('0.0.0.0', 9090), Handler).serve_forever()
