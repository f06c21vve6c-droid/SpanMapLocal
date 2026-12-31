# SpanMapLocal

A local, bounded source-code navigation tool for coding assistants. Find a small set of relevant source locations and verify the source rather than handing a model an entire repository. No API key or network connection is required.

## Why

Repeated repository discovery consumes context and time. SpanMapLocal builds a project-local structural and lexical index, returns compact file/line pointers, and detects stale source hashes. It supports Python AST navigation and lexical navigation for other selected languages. Use it when it improves navigation; ordinary scoped search still works for small tasks. Inferred relations are hints, not proof.

## Get started

Requires Python 3.10+ and no third-party Python libraries. Clone or unpack the distribution and run from its root. The following example is entirely fictional.

```sh
ROOT="$(pwd)/examples/demo"
python scripts/knowledge.py --root "$ROOT" init --include-dir src
python scripts/knowledge.py --root "$ROOT" build
python scripts/knowledge.py --root "$ROOT" --format tsv query total_price --limit 3
python scripts/knowledge.py --root "$ROOT" query total_price --limit 3
```

On Windows PowerShell, use `$root = (Resolve-Path .\examples\demo).Path` and pass `$root` in place of `"$ROOT"`. The JSON query includes the fingerprint; pass the returned ID and fingerprint to `expand --id ID --fingerprint FINGERPRINT` to view a bounded source span. After changes, run `update` explicitly. A stale map is not evidence that the file is unchanged.

## Local boundary

- Specify an exact local project root and explicit source scope. Technical documentation is included only by explicit selection. Do not select real customer data or secrets, even if they happen to have a source extension.
- The map is kept in `.knowledge-map/`, ignored by Git. It can contain source-derived symbols, paths, and approved decisions. Do not publish it, its logs, or actual project query responses.
- No network calls, telemetry, database, external embeddings, or API credentials are required by the core tool. This is not a security sandbox: use a trusted checkout, and review outputs before sending them to any model or service. Symlink and hard-link rejection does not replace operating system isolation against concurrent hostile filesystem changes.
- Source and generated index integrity are checked using SHA-256. A changed source invalidates the previous pointer. Verify exact source before making a code change or conclusion.
- The CLI output is bounded; the full generated graph is not sent by default. Output bytes are not model tokens. Do not claim token reductions without a matched real-model experiment.

## Tests

```sh
python -B -m unittest discover -s tests -v
```

The tests construct temporary synthetic projects to exercise isolated indices, stale fingerprints, bounded output, path safety, malformed input, and structural/lexical queries. The CI workflow runs Linux and Windows on Python 3.10 and 3.12. All four configurations passed the initial cross-platform validation after canonicalizing the synthetic fixture paths. See Actions for current test results.

## Project status

Initial experimental release. Only synthetic examples are included. Licensed under MIT; see LICENSE.

## Reproducible example measurement

Run `python -B tools/measure_demo.py`. It creates a fresh synthetic 21-file project, queries a known symbol, checks the exact selected span, and reports serialized byte counts. This comparison is against reading all files, not optimized grep or an LLM baseline. No claims about token savings on actual coding tasks are made here.

## Using with a coding assistant

Use the map only for broad or repeated code-navigation tasks. Set a narrow explicit source scope. Start with one compact query, expand the highest-ranked pointer at its fingerprint, and double-check the source. When the request is a known file or narrow search, use the direct method. Rebuild only when the index is stale or intentionally changed. Never send the full map or a private checkout to a third party.
