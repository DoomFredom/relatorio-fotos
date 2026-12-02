from html.parser import HTMLParser
from pathlib import Path
import subprocess
import tempfile
import json

class Scripts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.inside = False
        self.buf = []
        self.scripts = []
    def handle_starttag(self, tag, attrs):
        if tag == "script" and not dict(attrs).get("src"):
            self.inside = True
            self.buf = []
    def handle_data(self, data):
        if self.inside:
            self.buf.append(data)
    def handle_endtag(self, tag):
        if tag == "script" and self.inside:
            self.scripts.append("".join(self.buf))
            self.inside = False

parser = Scripts()
html = Path("index.html").read_text(encoding="utf-8")
parser.feed(html)
if not parser.scripts or parser.inside:
    raise SystemExit("Invalid script structure")
with tempfile.TemporaryDirectory() as d:
    for i, code in enumerate(parser.scripts):
        path = Path(d) / f"script-{i}.js"
        path.write_text(code, encoding="utf-8")
        subprocess.run(["node", "--check", str(path)], check=True)
        print(f"Script {i+1}: OK")
config = json.loads(Path("vercel.json").read_text())
assert any(h["key"].lower()=="content-security-policy" for rule in config["headers"] for h in rule["headers"])
print("CSP configuration: present")
print(f"Validated {len(parser.scripts)} inline scripts. Browser behavior and deployment not verified.")
