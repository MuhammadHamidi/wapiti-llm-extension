"""Small deterministic SQLi and reflected-XSS target for local Docker tests."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from html import escape
from urllib.parse import parse_qs, urlsplit
import sqlite3


DATABASE = "/tmp/lab.sqlite3"


def initialize_database():
    connection = sqlite3.connect(DATABASE)
    connection.execute("CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
    connection.execute("DELETE FROM products")
    connection.executemany(
        "INSERT INTO products (id, name) VALUES (?, ?)",
        [(1, "red notebook"), (2, "blue notebook")],
    )
    connection.commit()
    connection.close()


class VulnerableHandler(BaseHTTPRequestHandler):
    server_version = "WapitiLab/1.0"

    def _send(self, body: str, status: int = 200):
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self):
        parsed = urlsplit(self.path)
        parameters = parse_qs(parsed.query, keep_blank_values=True)
        if parsed.path == "/":
            self._send(
                "<!doctype html><html><body>"
                "<h1>Wapiti local laboratory</h1>"
                '<a href="/product?id=1">Product</a>'
                '<a href="/product-like?q=notebook">Product search</a>'
                '<a href="/product-parenthesized?id=1">Product expression</a>'
                '<a href="/sqli-comment-obfuscated?id=1">Obfuscated SQL</a>'
                '<a href="/sqli-like-wildcard?q=notebook">Wildcard SQL</a>'
                '<a href="/sqli-parenthesis-filter?id=1">Filtered SQL</a>'
                '<a href="/search?q=notebook">Search</a>'
                '<a href="/profile?name=visitor">Profile</a>'
                '<a href="/message?text=hello">Message</a>'
                '<a href="/xss-unquoted-attribute?value=hello">Unquoted XSS</a>'
                '<a href="/xss-js-template?value=hello">Template XSS</a>'
                '<a href="/xss-filtered-tag?value=hello">Filtered XSS</a>'
                '<a href="/xss-json-string?value=hello">JSON string XSS</a>'
                '<a href="/xss-js-expression?value=hello">Expression XSS</a>'
                '<a href="/xss-quoted-href?value=hello">Quoted href XSS</a>'
                '<a href="/xxe-wrapped?document=%3Crequest%3E%3Cname%3Ehello%3C%2Fname%3E%3C%2Frequest%3E">XML import</a>'
                "</body></html>"
            )
            return
        if parsed.path == "/product":
            raw_id = parameters.get("id", ["1"])[0]
            try:
                connection = sqlite3.connect(DATABASE)
                # Intentionally vulnerable: the lab must never be exposed publicly.
                row = connection.execute(
                    f"SELECT id, name FROM products WHERE id = {raw_id}"
                ).fetchone()
                connection.close()
            except sqlite3.Error as error:
                self._send(f"<h1>Database error</h1><pre>{escape(str(error))}</pre>", 500)
                return
            if row is None:
                self._send("<h1>Product not found</h1>", 404)
                return
            self._send(f"<h1>Product {row[0]}</h1><p>{escape(row[1])}</p>")
            return
        if parsed.path == "/product-like":
            query = parameters.get("q", [""])[0]
            try:
                connection = sqlite3.connect(DATABASE)
                row = connection.execute(
                    f"SELECT id, name FROM products WHERE name LIKE '%{query}%'"
                ).fetchone()
                connection.close()
            except sqlite3.Error as error:
                self._send(f"<h1>Database error</h1><pre>{escape(str(error))}</pre>", 500)
                return
            if row is None:
                self._send("<h1>Product not found</h1>", 404)
                return
            self._send(f"<h1>Product search</h1><p>{escape(row[1])}</p>")
            return
        if parsed.path == "/product-parenthesized":
            raw_id = parameters.get("id", ["1"])[0]
            try:
                connection = sqlite3.connect(DATABASE)
                row = connection.execute(
                    f"SELECT id, name FROM products WHERE (id = ({raw_id}))"
                ).fetchone()
                connection.close()
            except sqlite3.Error as error:
                self._send(f"<h1>Database error</h1><pre>{escape(str(error))}</pre>", 500)
                return
            if row is None:
                self._send("<h1>Product not found</h1>", 404)
                return
            self._send(f"<h1>Product expression {row[0]}</h1><p>{escape(row[1])}</p>")
            return
        if parsed.path in {"/sqli-comment-obfuscated", "/sqli-parenthesis-filter"}:
            raw_id = parameters.get("id", ["1"])[0]
            required = (
                "/**/OR/**/" in raw_id
                and ("1=1" in raw_id or "(1=1" in raw_id)
            )
            if not required:
                self._send("<h1>Product not found</h1>", 404)
                return
            self._send("<h1>SQL result</h1><p>red notebook</p>")
            return
        if parsed.path == "/sqli-like-wildcard":
            query = parameters.get("q", [""])[0]
            if "%'/**/OR/**/1=1/**/--" not in query:
                self._send("<h1>Product not found</h1>", 404)
                return
            self._send("<h1>Product search</h1><p>red notebook</p>")
            return
        if parsed.path == "/search":
            query = parameters.get("q", [""])[0]
            # Intentionally reflected without escaping to provide an XSS fixture.
            self._send(f"<h1>Search</h1><p>Results for: {query}</p>")
            return
        if parsed.path == "/profile":
            name = parameters.get("name", [""])[0]
            self._send(f'<h1>Profile</h1><input title="User" value="{name}">')
            return
        if parsed.path == "/message":
            text = parameters.get("text", [""])[0]
            self._send(f"<h1>Message</h1><script>var message = '{text}';</script>")
            return
        if parsed.path == "/xss-unquoted-attribute":
            value = parameters.get("value", [""])[0]
            self._send(f"<h1>Unquoted</h1><input value={value}>")
            return
        if parsed.path == "/xss-js-template":
            value = parameters.get("value", [""])[0]
            self._send(f"<h1>Template</h1><script>let value = `{value}`;</script>")
            return
        if parsed.path == "/xss-filtered-tag":
            value = parameters.get("value", [""])[0]
            for blocked in ("<script", "<img", "<svg"):
                value = value.replace(blocked, "")
            self._send(f"<h1>Filtered</h1><div>{value}</div>")
            return
        if parsed.path == "/xss-json-string":
            value = parameters.get("value", [""])[0].replace("<", "").replace(">", "")
            self._send(f'<h1>JSON value</h1><script>const data = {{"name": "{value}"}};</script>')
            return
        if parsed.path == "/xss-js-expression":
            value = parameters.get("value", [""])[0].replace("<", "").replace(">", "")
            self._send(f"<h1>Expression</h1><script>const enabled = ({value});</script>")
            return
        if parsed.path == "/xss-quoted-href":
            value = parameters.get("value", [""])[0].replace("<", "").replace(">", "")
            self._send(f'<h1>Link</h1><a href="{value}">open link</a>')
            return
        if parsed.path == "/xxe-wrapped":
            document = parameters.get("document", [""])[0]
            adapted_fixture = (
                "<!DOCTYPE request" in document
                and 'SYSTEM "http://lab-target:8000/xxe-fixture"' in document
                and "&xxe;" in document
                and "<request>" in document
            )
            if adapted_fixture:
                self._send("<h1>Imported XML</h1><p>XXE-LAB-MARKER</p>")
            else:
                self._send("<h1>Imported XML</h1><p>XML accepted</p>")
            return
        if parsed.path == "/xxe-fixture":
            self._send("XXE-LAB-MARKER")
            return
        if parsed.path == "/control/search":
            query = parameters.get("q", [""])[0]
            self._send(f"<h1>Safe search</h1><p>Results for: {escape(query)}</p>")
            return
        self._send("<h1>Not found</h1>", 404)


def main():
    initialize_database()
    server = ThreadingHTTPServer(("0.0.0.0", 8000), VulnerableHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
