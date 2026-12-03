"""Set the Great Docs navbar badge from the package being documented."""

import json
import tomllib
from pathlib import Path

# Quarto runs pre-render scripts in the generated great-docs project directory.
with Path("../pyproject.toml").open("rb") as source:
    version = tomllib.load(source)["project"]["version"]
badge = Path("_package_meta.json")
# Keep the release date only when Great Docs found the matching GitHub release.
if not badge.exists() or json.loads(badge.read_text(encoding="utf-8")).get("version") != version:
    badge.write_text(json.dumps({"version": version}), encoding="utf-8")
