#!/usr/bin/env bash
# Build the Chrome Web Store upload archive containing only runtime files.
# Works from the repo root or from inside extension/.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 is required to build the zip" >&2
  exit 1
fi

VERSION="$(python3 -c 'import json; print(json.load(open("manifest.json", encoding="utf-8"))["version"])')"
OUT_DIR="dist"
OUT="$OUT_DIR/catphish-$VERSION.zip"

mkdir -p "$OUT_DIR"

python3 - "$OUT" <<'PY'
import os
import sys
import zipfile

out = sys.argv[1]
runtime_entries = ["manifest.json", "background", "content", "popup", "icons"]
skip_names = {".DS_Store", ".gitkeep", "Thumbs.db"}

files = []
for entry in runtime_entries:
    if os.path.isfile(entry):
        files.append(entry)
    elif os.path.isdir(entry):
        for root, dirs, names in os.walk(entry):
            dirs.sort()
            for name in sorted(names):
                if name in skip_names:
                    continue
                files.append(os.path.join(root, name).replace(os.sep, "/"))
    else:
        sys.exit(f"error: missing runtime file or directory: {entry}")

with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
    for path in files:
        archive.write(path, path)

print(f"Wrote {out} ({len(files)} files)")
PY
