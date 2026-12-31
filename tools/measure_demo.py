"""Reproducible local byte-count demo; not a model-token benchmark."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'knowledge.py'

def run(root, *args):
    return subprocess.check_output([sys.executable, '-B', str(SCRIPT), '--root', str(root), *args])

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp).resolve() / 'fictional_project'
    src = root / 'src'
    src.mkdir(parents=True)
    for i in range(20):
        (src / f'module_{i:02}.py').write_text(''.join(f'def sample_{i}_{j}(x):\n    return x + {j}\n\n' for j in range(50)), encoding='utf-8')
    (src / 'target.py').write_text('def shipping_total(quantity, unit_cost):\n    return quantity * unit_cost\n', encoding='utf-8')
    run(root, 'init', '--include-dir', 'src')
    run(root, 'build')
    query = run(root, 'query', 'shipping_total', '--limit', '3')
    data = json.loads(query)
    match = data['matches'][0]
    assert match['path'] == 'src/target.py'
    span = run(root, 'expand', '--id', match['id'], '--fingerprint', data['fingerprint'])
    assert json.loads(span)['status'] == 'ok' and b'shipping_total' in span
    print(json.dumps({'files':len(list(src.glob('*.py'))), 'full_source_bytes':sum(p.stat().st_size for p in src.glob('*.py')), 'query_and_span_bytes':len(query)+len(span), 'measurement':'local serialized bytes, not tokens; comparison against reading all source files, not a model baseline'},indent=2))
