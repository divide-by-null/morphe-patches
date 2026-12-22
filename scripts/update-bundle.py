#!/usr/bin/env python3
"""Обновляет patches-bundle.json под свежий тег релиза.

Использование: scripts/update-bundle.py v1.0.1
Читает публичный ключ из morphe-signing.pub (плагин его кладёт рядом с приватным).
"""
import json
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

root = Path(__file__).resolve().parent.parent
tag = sys.argv[1]                      # например v1.0.1
version = tag.lstrip("v")
asset = f"morphe-patches-{version}.mpp"

bundle_path = root / "patches-bundle.json"
bundle = json.loads(bundle_path.read_text())

pub_key_file = root / "morphe-signing.pub"
if pub_key_file.exists():
    bundle["public_key"] = pub_key_file.read_text().strip()

bundle["version"] = version
bundle["download_url"] = f"https://github.com/divide-by-null/morphe-patches/releases/download/{tag}/{asset}"
bundle["created_at"] = datetime.now(timezone(timedelta(hours=3))).isoformat(timespec="seconds")

bundle_path.write_text(json.dumps(bundle, ensure_ascii=False, indent=2) + "\n")

# patches-list.json: версия бандла
list_path = root / "patches-list.json"
if list_path.exists():
    lst = json.loads(list_path.read_text())
    lst["version"] = version
    list_path.write_text(json.dumps(lst, ensure_ascii=False, indent=2) + "\n")

print(f"patches-bundle.json -> {version}, asset {asset}")