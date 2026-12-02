import os
import json
import tempfile
from http.server import HTTPServer, BaseHTTPRequestHandler
from main import run_analysis_dict

PORT = 5000

class DigitalGhostHandler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        # Professional minimal logging
        print(f"[DIGITAL GHOST] {self.address_string()} - {format % args}")

    def do_GET(self):
        clean_path = self.path.split("?")[0]
        if clean_path == "/" or clean_path == "/index.html":
            self.serve_file("templates/index.html", "text/html")
        elif clean_path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
        elif clean_path.startswith("/static/"):
            filepath = clean_path.lstrip("/")
            if filepath.endswith(".css"):
                self.serve_file(filepath, "text/css")
            elif filepath.endswith(".js"):
                self.serve_file(filepath, "application/javascript")
            elif filepath.endswith(".png"):
                self.serve_file(filepath, "image/png")
            elif filepath.endswith(".jpg") or filepath.endswith(".jpeg"):
                self.serve_file(filepath, "image/jpeg")
            elif filepath.endswith(".ico"):
                self.serve_file(filepath, "image/x-icon")
            else:
                self.send_error(404, "Static file not found")
        else:
            self.send_error(404, "Page not found")

    def serve_file(self, rel_path, content_type):
        base_dir = os.path.dirname(os.path.abspath(__file__))
        full_path = os.path.join(base_dir, rel_path)
        if not os.path.exists(full_path):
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
        if self.path == "/api/scan":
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

                # Extract boundary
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
                                    filename = extracted_name

                            # Extract file body bytes
                            file_data = part[headers_end + 4:]
                            # Strip trailing \r\n-- or \r\n
                            if file_data.endswith(b"\r\n"):
                                file_data = file_data[:-2]

                if not file_data:
                    self.send_json_error("No file payload extracted", 400)
                    return

                upload_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads")
                os.makedirs(upload_dir, exist_ok=True)
                temp_filepath = os.path.join(upload_dir, filename)

                with open(temp_filepath, "wb") as f:
                    f.write(file_data)

                try:
                    result = run_analysis_dict(temp_filepath)
                    self.send_json_response(result)
                finally:
                    if os.path.exists(temp_filepath):
                        try:
                            os.remove(temp_filepath)
                        except Exception:
                            pass

            except Exception as error:
                self.send_json_error(f"Security engine error: {str(error)}", 500)
        else:
            self.send_error(404, "API endpoint not found")

    def send_json_response(self, data, status=200):
        json_bytes = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(json_bytes)))
        self.end_headers()
        self.wfile.write(json_bytes)

    def send_json_error(self, message, status=400):
        self.send_json_response({"error": message}, status=status)

def run_server():
    server_address = ("127.0.0.1", PORT)
    httpd = HTTPServer(server_address, DigitalGhostHandler)
    print("\n========================================================")
    print("  DIGITAL GHOST CYBERSECURITY WEB DASHBOARD             ")
    print(f"  Server listening on: http://127.0.0.1:{PORT}           ")
    print("========================================================\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down DIGITAL GHOST Web Server.")
        httpd.server_close()

if __name__ == "__main__":
    run_server()
