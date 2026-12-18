"""Download the CISA Known Exploited Vulnerabilities catalog to data/kev.json."""
import urllib.request
from pathlib import Path

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
out = Path(__file__).resolve().parent.parent / "data/kev.json"
out.write_bytes(urllib.request.urlopen(URL, timeout=60).read())
print("wrote", out)
