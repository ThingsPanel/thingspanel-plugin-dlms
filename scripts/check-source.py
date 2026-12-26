#!/usr/bin/env python3
"""Offline provenance/packaging checks; not a complete legal opinion."""
from pathlib import Path
import hashlib,json,re,subprocess,sys
ROOT=Path(__file__).resolve().parents[1]
MODULES={
 'github.com/eclipse/paho.mqtt.golang':('v1.5.0','EDL-1.0'),
 'github.com/gorilla/websocket':('v1.5.3','BSD-2-Clause'),
 'github.com/thingspanel/device-connector-sdk-go':('v1.1.0','Apache-2.0'),
 'gitlab.com/circutor-library/gosem':('v1.3.5','MIT'),
 'golang.org/x/net':('v0.27.0','BSD-3-Clause'),
 'golang.org/x/sync':('v0.7.0','BSD-3-Clause'),
}
issues=[]
files=[p for p in ROOT.rglob('*') if p.is_file() and '.git' not in p.relative_to(ROOT).parts]
for p in files:
 rel=p.relative_to(ROOT).as_posix()
 if p.suffix in ['.py','.whl'] and rel!='scripts/check-source.py':issues.append('unexpected Python runtime/material: '+rel)
 if any(part in ['bridge','.venv','live','upstream-source'] for part in p.relative_to(ROOT).parts):issues.append('legacy/runtime directory: '+rel)
 if p.suffix in ['.go','.mod','.sum']:
  text=p.read_text(errors='replace')
  if re.search(r'gurux|gurux_bridge|go:embed',text,re.I):issues.append('legacy implementation reference: '+rel)
  # Legacy environment names in a negative regression test demonstrate that
  # no subprocess is used; forbid them in production, not in that test.
  if not rel.endswith('_test.go') and re.search(r'DLMS_BRIDGE_PATH|DLMS_PYTHON',text):issues.append('legacy runtime configuration dependency: '+rel)
  if re.search(r'SPDX-License-Identifier:\s*(?:AGPL|GPL|LGPL)',text,re.I):issues.append('restricted SPDX source: '+rel)
 if rel.startswith('examples/') and re.search(r'gurux|local.*bridge',p.read_text(errors='replace'),re.I):issues.append('legacy packaging description: '+rel)
 if rel.startswith('vendor/'):
  rest=rel[7:]
  if rel!='vendor/modules.txt' and not any(rest.startswith(m+'/') for m in MODULES):issues.append('unlisted vendored module: '+rel)
parsed={}
for line in (ROOT/'vendor/modules.txt').read_text().splitlines():
 if line.startswith('# ') and not line.startswith('##'):
  parts=line.split();parsed[parts[1]]=parts[2]
if parsed!={m:v[0] for m,v in MODULES.items()}:issues.append('vendored module/version set does not match approved fixed set')
licenses={}
for module,(version,license) in MODULES.items():
 directory=ROOT/'third_party/licenses'/(module+'@'+version)
 if not (directory/'LICENSE').is_file():issues.append('missing license: '+module)
 for p in directory.iterdir():
  if p.is_file():licenses[p.relative_to(ROOT).as_posix()]=hashlib.sha256(p.read_bytes()).hexdigest()
# Strings inside EPL's dual-license text are not GPL source or a selected GPL
# license. Keep those original notices, select Paho EDL, never erase them.
result={'ok':not issues,'issues':issues,'approved_modules':{m:{'version':v,'license':l} for m,(v,l) in MODULES.items()},'license_hashes':licenses,'scope':'static allowlist/provenance checks only; no platform, hardware, image or full legal clearance'}
print(json.dumps(result,ensure_ascii=False,indent=2))
sys.exit(1 if issues else 0)
