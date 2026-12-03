# D3FEND evaluation pilot

Issue #193 asks about D3FEND. This five-technique source manifest is a small,
convenience pilot, not a representative sample or production mapping. It records
MITRE's D3FEND 1.6.0 technique IDs and canonical pages; verify the source text
against the pinned release when preparing a run. See MITRE's
[ontology releases](https://d3fend.mitre.org/resources/ontology/) and
[terms of use](https://d3fend.mitre.org/tou/) before copying source text.

Obtain independent, expert-reviewed CRE outcomes before scoring. Keep the
review file separate from pipeline inputs and do not infer equivalence merely
from a D3FEND-to-NIST-to-CRE path. Record the actual reviewer and evidence;
proposed or model-generated labels alone do not establish ground truth. The
preparation script cannot verify the truthfulness of these declarations.

The review file is a JSON array, with one entry per manifest ID:

```json
[{"id":"D3-AL", "reviewer":"reviewer identity", "evidence":"reviewed evidence and rationale", "text":"source technique text", "cre_ids":["123-456"]}]
```

The example ID is illustrative, not a D3FEND-to-CRE mapping. Supply all five
independently reviewed entries; missing, extra, duplicate, or unreviewed rows
are rejected. The script checks for literal CRE IDs in input text and titles,
but reviewers must also prevent semantic leakage and ensure the source text
and technique ID match the URL and pinned version; the website URLs are live,
not version-pinned, and the tool cannot verify their contents. Store any MITRE text and attribution in accordance
with its terms. No technique text or gold labels are included here.

For a reviewed no-match example, set `decision` to `review`, `cre_ids` to an
empty array and `reason_code` to `NO_CANDIDATES`. It is emitted as a
`hard_negative` row. The harness fits its calibration on the same input rows;
use a separately held-out, independently reviewed set to assess generalization.
Five pilot cases alone are not sufficient for a reliable calibration or a
framework-wide accuracy claim.

```bash
PYTHONPATH=. python scripts/prepare_d3fend_evaluation.py \
  --manifest application/tests/librarian/fixtures/d3fend_evaluation_sources.json \
  --reviews /path/to/reviewed.json --output /tmp/d3fend-gold.json

PYTHONPATH=. python scripts/evaluate_librarian.py \
  --dataset /tmp/d3fend-gold.json --use_live_embeddings \
  --cache_file /path/to/populated-cache.sqlite
```

The live run requires compatible populated CRE embeddings, an embedding
provider, and the cross-encoder dependencies. It may incur provider charges.
Record source and cache versions, model, settings, sample selection, and cost.
Report recall@k and top-1 accuracy on the reviewed sample; a five-row pilot is
not a framework-wide accuracy estimate. Existing harness calibration fits on
its input data, so a tiny sample cannot establish generalizable calibration or
decision quality. Compare changes on a separate held-out evaluation set and
track incorrect automatic links as well as review/abstention rates.

The offline harness checks the input boundary and explicit resolver only; it
does not measure semantic mapping accuracy. Never treat its pass as an accuracy
result. This workflow does not create graph links.
