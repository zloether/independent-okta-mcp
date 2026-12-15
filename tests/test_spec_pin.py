import hashlib
import json
from importlib.resources import files

import yaml

SPECS = files("okta_mcp") / "data" / "specs"


def test_spec_matches_pin() -> None:
    pin = json.loads((SPECS / "PINNED.json").read_text())
    spec = (SPECS / "management-minimal.yaml").read_bytes()
    assert hashlib.sha256(spec).hexdigest() == pin["sha256"]
    assert pin["url"].startswith("https://raw.githubusercontent.com/")
    assert pin["commit"] in pin["url"]


def test_the_json_the_server_loads_is_the_pinned_yaml() -> None:
    # `load_spec` reads the JSON (fast); the YAML is what the sha256 pins. A spec update that
    # changed one without the other fails here: re-run `scripts/update-spec.py`.
    pinned = yaml.load((SPECS / "management-minimal.yaml").read_bytes(), Loader=yaml.CSafeLoader)
    assert json.loads((SPECS / "management-minimal.json").read_bytes()) == pinned
