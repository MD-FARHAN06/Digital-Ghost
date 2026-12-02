import json
import os
import shutil
import sys
import tempfile
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from main import run_analysis_dict


class handler(BaseHTTPRequestHandler):
    def _resolve_route(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        if "__route" in qs and qs["__route"]:
            route = qs["__route"][0]
            return route if route.startswith("/") else "/" + route
        return parsed.path

    def do_HEAD(self):
        clean_path = self._resolve_route()
        if clean_path in ("/", "/index.html", "/api/index"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
        else:
            self.send_response(204)
            self.end_headers()

    def do_GET(self):
        clean_path = self._resolve_route()
        if clean_path in ("/", "/index.html", "/api/index"):
            self.serve_file("templates/index.html", "text/html; charset=utf-8")
        elif clean_path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
        elif clean_path.startswith("/static/"):
            rel_path = os.path.normpath(clean_path.lstrip("/")).replace("\\", "/")
            if not rel_path.startswith("static/"):
                self.send_error(403, "Forbidden")
                return
            if rel_path.endswith(".css"):
                self.serve_file(rel_path, "text/css; charset=utf-8")
            elif rel_path.endswith(".js"):
                self.serve_file(rel_path, "application/javascript; charset=utf-8")
            elif rel_path.endswith(".png"):
                self.serve_file(rel_path, "image/png")
            elif rel_path.endswith(".jpg") or rel_path.endswith(".jpeg"):
                self.serve_file(rel_path, "image/jpeg")
            elif rel_path.endswith(".ico"):
                self.serve_file(rel_path, "image/x-icon")
            else:
                self.send_error(404, "Static file not found")
        else:
            self.send_error(404, "Page not found")

    def serve_file(self, rel_path, content_type):
        full_path = os.path.join(BASE_DIR, rel_path)
        if not os.path.isfile(full_path):
            self.send_error(404, f"File not found: {rel_path}")
            return

        try:
            with open(full_path, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        except Exception as e:
            self.send_error(500, f"Error reading file: {str(e)}")

    def do_POST(self):
        clean_path = self._resolve_route()
        if clean_path not in ("/api/scan", "/api/index"):
            self.send_error(404, "API endpoint not found")
            return

        try:
            content_type = self.headers.get("Content-Type", "")
            if "multipart/form-data" not in content_type:
                self.send_json_error("Expected multipart/form-data header", 400)
                return

            content_length = int(self.headers.get("Content-Length", 0))
            if content_length <= 0:
                self.send_json_error("Empty request payload", 400)
                return

            body_bytes = self.rfile.read(content_length)

            boundary = None
            for param in content_type.split(";"):
                param = param.strip()
                if param.startswith("boundary="):
                    boundary = param.split("=", 1)[1].strip('"').encode()
                    break

            if not boundary:
                self.send_json_error("Could not parse multipart boundary", 400)
                return

            parts = body_bytes.split(b"--" + boundary)
            filename = "scan_payload.pdf"
            file_data = None

            for part in parts:
                if b'name="file"' in part:
                    headers_end = part.find(b"\r\n\r\n")
                    if headers_end != -1:
                        headers_part = part[:headers_end].decode("utf-8", errors="ignore")
                        if 'filename="' in headers_part:
                            extracted_name = headers_part.split('filename="')[1].split('"')[0]
                            if extracted_name:
                                filename = os.path.basename(extracted_name) or filename

                        file_data = part[headers_end + 4:]
                        if file_data.endswith(b"\r\n"):
                            file_data = file_data[:-2]
                        break

            if not file_data:
                self.send_json_error("No file payload extracted", 400)
                return

            tmp_dir = tempfile.mkdtemp(prefix="dg_scan_")
            temp_filepath = os.path.join(tmp_dir, filename)
            with open(temp_filepath, "wb") as f:
                f.write(file_data)

            try:
                result = run_analysis_dict(temp_filepath)
                self.send_json_response(result)
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)

        except Exception as error:
            self.send_json_error(f"Security engine error: {str(error)}", 500)

    def send_json_response(self, data, status=200):
        json_bytes = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(json_bytes)))
        self.end_headers()
        self.wfile.write(json_bytes)

    def send_json_error(self, message, status=400):
        self.send_json_response({"error": message}, status=status)
