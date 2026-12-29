#!/usr/bin/env python3
"""Génère la page Ports d'ASK à partir de tools/docs/ports_data.py :
docs/images/ports-*-{fr,en}.svg, docs/ports.md, docs/ports.en.md, docs/ports.html,
et pour l'interface Leptos tools/docs/ui/ports_data.json (données + SVG « inline », lues par
tools/docs/ui/ports.rs via include_str!).

Usage : python3 tools/docs/schema-ports.py
"""
import json
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
RACINE = ICI.parents[1]
sys.path.insert(0, str(ICI))
import ports_schema  # noqa: E402
from ports_data import DONNEES  # noqa: E402

if __name__ == '__main__':
    for p in ports_schema.generer(DONNEES, RACINE):
        print(p.relative_to(RACINE))
    ui = ICI / 'ui' / 'ports_data.json'
    ui.parent.mkdir(exist_ok=True)
    ui.write_text(json.dumps(ports_schema.module_ui(DONNEES), ensure_ascii=False, separators=(',', ':')) + '\n', encoding='utf-8')
    print(ui.relative_to(RACINE))
