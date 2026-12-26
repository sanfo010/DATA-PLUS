"""Locate a lab button from accessibility or OCR, only on a disposable emulator."""
import csv
import os
from pathlib import Path
import re
import xml.etree.ElementTree as ET

root = Path(os.environ['RUNNER_TEMP'])
try:
    for node in ET.parse(root / 'ui.xml').iter('node'):
        if 'Tester le VPN par USB' in (node.get('content-desc', '') + node.get('text', '')):
            a, b, c, d = map(int, re.findall(r'\d+', node.get('bounds')))
            print((a + c) // 2, (b + d) // 2)
            raise SystemExit(0)
except (ET.ParseError, ValueError):
    pass
with (root / 'probe.tsv').open() as text:
    rows = [r for r in csv.DictReader(text, delimiter='\t', quoting=csv.QUOTE_NONE) if r.get('text', '').strip()]
for index, row in enumerate(rows):
    group = rows[index:index + 5]
    if ' '.join(w['text'] for w in group).casefold() == 'tester le vpn par usb':
        word = group[2]
        print(int(word['left']) + int(word['width'])//2, int(word['top']) + int(word['height'])//2)
        raise SystemExit(0)
raise SystemExit(1)
