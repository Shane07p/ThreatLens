# Decisions

Deviations from [spec.md](../spec.md),
with reasons. Append, don't rewrite.

Several entries below also correct the original phase 1-3 data sources guide. That guide has
been folded into [data-sources.md](data-sources.md) — which carries the corrections rather
than the mistakes — and removed from the repository. Its content lives on there; the
decisions here record what was wrong with it and why.

---

### D1 — `uv add`, not `pip install --break-system-packages`

**Spec says:** `pip install stix2 --break-system-packages`, same for
`sentence-transformers`.

**We do:** `uv add stix2`.

**Why:** the repo is already a `uv` project (`pyproject.toml`, `.python-version` = 3.12).
`--break-system-packages` exists to override PEP 668 protection on an externally-managed
system Python — installing into the OS interpreter, unpinned, invisible to `pyproject.toml`.
That defeats reproducibility, which is the one thing an eval-driven project cannot lose.

---

### D2 — PostgreSQL + pgvector, not Neo4j

**Spec says:** either; Postgres recommended.

**We do:** Postgres, decided.

**Why:** graph filter *then* vector rank is one query in one system. Neo4j splits graph and
vectors across two stores and two round trips, and the retrieval pipeline restricts vector
search to subgraph node ids on every query — cheap in SQL, awkward across a boundary.
Traversal over the edge table covers the depth this project needs (≤3 hops); D20
explains why it is a level-by-level walk rather than one recursive CTE.

---

### D3 — Scope the NVD pull; do not paginate the whole database

**Guide says:** paginate `resultsPerPage=2000`, incrementing `startIndex` until
`totalResults`.

**We do:** pull only (a) CVEs referenced by the mappings dataset, (b) the CISA KEV catalog,
(c) optionally a recent date window.

**Why:** the full NVD is 250k+ records. CVEs with no `ENABLES` edge are unreachable by
traversal and can never appear in an answer — they inflate the vector index, slow the
baseline, and make the naive-RAG row of the ablation table *look worse for the wrong
reason*. Comparing configs requires the same corpus with the same signal-to-noise.

---

### D4 — Metric definitions land in Phase 2; a minimal runner lands in Phase 3

**Spec says:** eval harness in week 5; week 3 says "measure the baseline and keep the
number."

**We do:** freeze the holdout format and write `eval/metrics.py` in Phase 2; ship a minimal
`eval/harness.py` in Phase 3 that produces row A.

**Why:** a baseline measured by ad-hoc code in week 3 and compared against harness output in
week 5 is not a comparison. Row A must come out of the same code path as rows C–E or the
headline claim is unsupported.

---

### D5 — `CHAINS_TO` defined narrowly, by actor co-occurrence

**Spec says:** "derived: techniques commonly used together / in sequence" — flagged as the
fuzziest edge.

**We do:** A→B if ≥3 distinct actors are documented using both, directed by kill-chain phase
order, weight = shared-actor count normalized.

**Why:** it is derivable from data already in the graph (`USES` edges), the threshold is a
single tunable, and it is honestly describable as co-occurrence rather than observed
sequence. The README says so explicitly. Overclaiming here is the cheapest way to lose
credibility with anyone who knows the data.

---

### D6 — Chunk long node text; embed chunks, score nodes

**Guide says:** "embed every node's description text."

**We do:** chunk to ≤512 tokens into `node_chunks`, embed chunks, node score = max over
chunks.

**Why:** `bge-small-en-v1.5` truncates at 512 tokens. Several ATT&CK technique descriptions
exceed that, so naive embedding silently drops the tail of exactly the longest, most
detailed descriptions — a quiet recall loss that would be attributed to the retrieval
strategy instead of the encoder.

Chunks are measured with the model's tokenizer, node name included. The first version counted
300 words instead, and 63 of the 1,839 ATT&CK chunks were still too long, up to 855 tokens.

---

### D7 — ATT&CK ids come from `external_references`

**Guide implies:** objects carry their ATT&CK id.

**Reality:** `T1190` lives in `external_references[]` where `source_name == "mitre-attack"`,
field `external_id`. The same entry's `url` is the citation target. Without this the
mappings dataset (keyed on `T####`) cannot join to the STIX objects at all.

---

### D8 — `BELONGS_TO` comes from `kill_chain_phases`, not a relationship object

**Guide says:** technique→tactic comes from `relationship` objects.

**Reality:** there is no `relationship` linking `attack-pattern` to `x-mitre-tactic`. The
link is `attack-pattern.kill_chain_phases[].phase_name` (where
`kill_chain_name == "mitre-attack"`) matched against `x-mitre-tactic.x_mitre_shortname`.
Following the guide literally yields zero tactic edges and a graph that cannot answer "what
tactic is this."

---

### D9 — Filter `revoked` and `x_mitre_deprecated`

**Guide says:** loop all objects, branch by `type`.

**We do:** skip `revoked: true` and `x_mitre_deprecated: true`, and drop edges referencing
skipped objects.

**Why:** retired techniques are still in the bundle. They will never be correct answers
against current ground truth, but they will compete in vector search and depress recall.

---

### D10 — Record the ATT&CK version from `x-mitre-collection`

The bundle contains an `x-mitre-collection` object carrying `x_mitre_version`. Read it, store
it in `ingest_runs`, cite it in the README. "Built against ATT&CK v19.1" is a reproducibility
claim; "built against ATT&CK" is not.

---

### D11 — Manual agent loop, not the SDK tool runner  *(SUPERSEDED by D16)*

**Spec says:** "the raw agentic loop (~15 lines)".

**We do:** manual loop in `agent/loop.py`.

**Why:** the eval harness needs to count and log every retrieval call per query (tool-call
count is a reported metric, and row E's cost story depends on it). The SDK tool runner is a
fine default elsewhere; here the instrumentation is the point. Iterations are capped at
`MAX_AGENT_STEPS`.

---

### D12 — Model config is fixed and constrained

`claude-opus-5`, `thinking={"type": "adaptive"}`, `output_config={"effort": "high"}`.
No `temperature`, `top_p`, `top_k`, or `budget_tokens` — all return **400** on this model.
`stop_reason == "refusal"` is a normal HTTP 200 and must be handled before reading
`content`; this is a security-adjacent domain and it will happen.

---

### D13 — Holdout is committed; raw snapshots are not

`data/eval/holdout.jsonl` and `data/manifest.json` are in git. `data/raw/` is not.

**Why:** the holdout is small, is public data, and is the only way someone else can check
the ablation table. The snapshots are large and reconstructible from the manifest's URLs and
checksums.

---

### D14 — Multi-provider LLM support behind one protocol  *(adapter design SUPERSEDED by D16)*

**Spec says:** "Anthropic SDK (or any LLM SDK) native tool-use."

**We do:** an `llm/` package with a `Provider` protocol and three adapters covering seven
providers — Claude, OpenAI, Gemini, Groq, DeepSeek, Qwen, Kimi.

**Why three, not seven:** OpenAI, Groq, DeepSeek, Qwen (DashScope compat endpoint), and Kimi
(Moonshot) all speak the OpenAI wire format. One `OpenAICompatProvider` parameterized by
`base_url` covers all five. Anthropic and Gemini have genuinely different message and
tool schemas and get their own adapters.

**Consequences to respect:**
- No vendor SDK may be imported outside `llm/`. The moment `agent/loop.py` imports
  `anthropic` directly, the abstraction is dead and swapping providers becomes a rewrite.
- Tool-calling fidelity varies a lot across these models, and the agentic loop (Phase 6)
  depends on it. Every provider must pass a shared tool-use conformance test before being
  listed as supported. A provider that cannot reliably emit tool calls is a provider the
  agent cannot use, regardless of how good its prose is.
- **Provider is an evaluation axis, not an ablation row.** Rows A–E must all run on the same
  provider or the comparison is confounded. To compare providers, run the whole table again
  and report it as a separate result.
- Cost and latency differ by more than an order of magnitude across these. Report which
  provider produced any published number.

---

### D16 — LangChain for providers, LangGraph for the agent loop

**Spec says:** "The raw agentic loop (~15 lines); tools = graph queries + retrieval. Add
LangGraph only if you later want checkpointed multi-step runs." Supersedes D11.

**We do:** `init_chat_model` + `bind_tools` for provider normalization, and LangGraph for
the Phase 6 agent loop.

**Why LangChain over hand-written adapters:** `init_chat_model` normalizes messages and
tool-calling across Anthropic, OpenAI, Gemini, Groq, and DeepSeek natively; Qwen and Kimi go
through `ChatOpenAI` with a custom `base_url`. That deletes roughly 250 lines of adapter
code we would otherwise own and maintain.

**Why LangGraph:** checkpointing is the real argument. An eval sweep over ~160 holdout CVEs
that dies at #140 currently restarts from zero; a checkpointer resumes it. Explicit graph
state also beats a hand-rolled loop once retry, re-query, and step-budget logic land.

**The line that must hold — LangGraph is Phase 6 only:**

| Config | Path | Framework |
|---|---|---|
| A–D | `retrieval/pipeline.py` | **None.** Plain Python, deterministic, LLM-free. |
| E | `agent/graph.py` | LangGraph |

Configs A–D produce the retrieval metrics the headline claim rests on. They must be exactly
reproducible, so they do not import LangChain or LangGraph at all. Routing them through an
agent framework would add a dependency and a nondeterminism surface to precisely the rows
that need neither.

**Consequences to respect:**
- The `Provider` seam stays (~20 lines). LangChain must never be load-bearing — if
  `langchain-anthropic` lags on a parameter we need, we drop to the raw SDK for that
  provider without touching `agent/`.
- **Verify adaptive thinking and `output_config.effort` are actually surfaced** by the
  installed `langchain-anthropic` before relying on it. These are recent Anthropic
  parameters; if they are only reachable via blind `model_kwargs`, that is worse than
  calling the SDK directly, because a 400 then returns through two layers.
- Token accounting per provider still has to be verified. The eval table reports tokens and
  cost per config, and a field LangChain does not normalize becomes a silently blank column.
- Tool-call counts come from LangGraph state, not from wrapping the SDK.

---

### D15 — CI gates on lint + `not eval`; never on the LLM suite

GitHub Actions runs `ruff check`, `ruff format --check`, and `pytest -m "not eval"` against a
`pgvector/pgvector:pg16` service container.

**Why exclude `eval`:** those tests call a paid API and are non-deterministic. A pipeline that
goes red because a model phrased something differently — or because someone's key ran out —
teaches the team to ignore the pipeline. Eval runs are deliberate and manual.

---

### D17 — The traversal cycle guard is a cost bound, not a termination bound

*Superseded in part by D20: the walk is no longer a recursive CTE. The reasoning about
what the guard bounds still explains why the old query blew up.*

[graph-schema.md](graph-schema.md) says of `NOT e.dst = ANY(w.path)`: *"Cycle guard is not
optional — without this it never terminates."* That reasoning is wrong, and the correction
matters because it changes what has to be tested.

`max_depth` already bounds the recursion; a cyclic graph terminates without the guard. And a
route that revisits a node always costs more than the route that reached it first, so
`DISTINCT ON (id) ... ORDER BY cost` discards the revisiting row regardless. Removing the
guard leaves **every assertion about results passing** — proven by mutation: deleting it and
re-running the traversal suite was green.

What it actually bounds is the size of the intermediate `walk` relation. Six fully-connected
nodes at `max_depth=10` is `6 × 5^10` rows — tens of millions out of thirty edges. With the
guard a path cannot repeat a node, so nothing beyond six hops survives.

**Consequences:**
- The guard stays, for the reason above rather than the one originally written down.
- The test that protects it asserts *time*, not results: a dense cycle under
  `pytest.mark.timeout`. A results-based cycle test passes either way and proves nothing.
- `CHAINS_TO` is derived from actor co-occurrence and is symmetric before kill-chain
  ordering is applied, so dense cycles are the ordinary shape here, not a corner case.

### D18 — Tactic order is read from the matrix object, never hard-coded

[graph-schema.md](graph-schema.md) specifies `tactic_order` as *"a static map of the 14
Enterprise tactic shortnames to their kill-chain index"*. Written as a literal, that map is
already wrong: v19.2 renamed TA0005 Defense Evasion to **Stealth** and split **TA0112 Defense
Impairment** out of it, so the enterprise matrix has fifteen tactics, not fourteen.

Nothing on an `x-mitre-tactic` object records its position. The `x-mitre-matrix` object
carries `tactic_refs` in kill-chain order — reconnaissance first, impact last — and that is
the only place the sequence appears.

**Consequences:**
- The parser reads the order off the matrix and stores it as `attrs.order` on each tactic
  node, so chain derivation reads the graph rather than re-parsing the bundle.
- A tactic absent from the matrix gets `order: None`, not a sentinel index. A fabricated `0`
  would read as "first" and chain that technique to everything downstream of it.
- The real-bundle test asserts the orders form a dense `0..n-1` range and that
  reconnaissance is first, rather than pinning a count that moves every release.

### D19 — CHAINS_TO saturates at a fixed count, and min_shared_actors=3 stands

The derivation SQL in [graph-schema.md](graph-schema.md) normalizes weight as
`count(*) / max_shared`. Taking `max_shared` from the run's own maximum scores the single
strongest pair 1.0 however thin its evidence, and shifts every weight in the graph whenever
one new pair appears. Weight is therefore `LEAST(shared / 10, 1.0)` against a fixed
saturation constant.

On v19.2 the threshold of 3 yields **9,555 chains**, more than every ingested edge kind
combined. Spot-checked as the phase doc requires:

*Strongest edges* read as textbook intrusion sequences — Spearphishing Attachment → Malicious
File (75 shared actors), PowerShell → Ingress Tool Transfer (58), Windows Command Shell →
Ingress Tool Transfer (53), Registry Run Keys → Ingress Tool Transfer (45).

*At the threshold*, where a third of the edges sit, a random ten was roughly seven plausible
(Phishing for Information → Exploit Public-Facing Application; Local Account → Data Encrypted
for Impact) to three weak (Code Repositories → Proxy; Windows Command Shell → Fast Flux DNS).
Mixed, but not noise-dominated, so the threshold stays.

**Consequences:**
- These edges are inferred, not published. They say enough documented actors use both
  techniques in kill-chain order — **not** that anyone observed A followed by B. Anywhere
  they are surfaced must say so; describing them as attack-path data is overclaiming.
- The shared-actor count is stored on each edge so any single chain can be challenged.
- The derivation replaces rather than merges: a chain whose evidence weakened must vanish,
  because nothing in the graph would mark it stale.
- Density has a latency cost. Traversing `CHAINS_TO` from one technique measures 19 ms at
  depth 1, 34 ms at depth 2 and **494 ms at depth 3** — roughly 15× per level. The
  `max_depth=3` default is now load-bearing for latency as well as for semantics.
  (D20 removed that cost: depth 3 now runs at a 29 ms p95.)

---

### D20 — Traversal walks one level at a time and prunes to the budget

**Spec says:** recursive SQL CTEs for traversal.

**We do:** one indexed query per depth for the arcs leaving the frontier, with Python keeping
the cheapest route to each node and carrying only the cheapest `node_budget` routes into the
next level (#44).

**Why:** the recursive CTE enumerated every simple path up to `max_depth`, then
deduplicated, sorted and applied `LIMIT`. `node_budget` capped the output, not the work.
Postgres allows no aggregation, `DISTINCT ON` or `LIMIT` inside the recursive term, so the
budget could not be enforced inside the CTE. Measured on the real graph, 60 seed techniques
walking `CHAINS_TO` with a budget of 200:

| Depth | CTE p95 | CTE max | Level walk p95 | Level walk max |
|---|---|---|---|---|
| 3 | 188 ms | 306 ms | 29 ms | 30 ms |
| 4 | 3,898 ms | 4,993 ms | 36 ms | 39 ms |

**Why the pruning cannot change the answer:** every step costs `1 / max(weight, 0.01)`,
which is positive. If a route is dropped at some level, at least `node_budget` other nodes
were already reached more cheaply. Anything the dropped route leads to costs more than all
of them, so it could never make the final cut. A property test compares the walk against an
unpruned brute-force enumeration on random small graphs, with weights whose inverses are
exact so that ties are real ties.

**Consequences:**
- A walk is `max_depth + 2` round trips instead of one. Locally that is under a millisecond
  each, far less than what the CTE spent enumerating paths.
- Among equally cheap routes the shortest is reported. The CTE reported an arbitrary one:
  119 nodes across 240 sampled walks had a different `depth` for that reason alone.
- Costs are computed in Python from the weights as Postgres sends them (`0.3`, not float4's
  `0.30000001`). They differ from the CTE's in the seventh significant digit, and one
  real-graph walk broke a tie at the budget boundary differently: the CTE ranked two
  cost-5.0 routes apart by that rounding noise, while the walk treats them as a tie and
  breaks it by id.
- No statement timeout was added. Each level queries at most `node_budget` frontier ids
  through the `(src, kind)` and `(dst, kind)` indexes, so no single statement can run away.
  A timeout would only guard against a misconfigured `node_budget`.
- Nothing about how the results are used changes. `traverse` keeps its signature, and the
  CLI, `chains()` and every existing assertion are untouched.

---

### D21 — Every mapping column is ground truth, weighted by how directly it links

**Spec says:** primary impact 1.0, secondary 0.5; the other columns are not mentioned.

**We do:** read all four technique columns: primary impact 1.0, secondary impact 0.5,
exploitation technique 0.5, uncategorized 0.25. One edge per (CVE, technique) pair, at its
strongest weight. Equal weights go to the earlier column, whichever row each listing is on
(#28).

**Why:** measured on the real file, the impact columns cover only 373 of 836 CVEs. 451 have
techniques only under `Uncategorized`, which MITRE mapped but did not classify. Under the
impact-only rule those CVEs have no route into ATT&CK at all, and a 20% holdout is about 75
CVEs, where a Wilson interval is roughly twice as wide. With all four columns:

| | Impact columns only | All four columns |
|---|---|---|
| CVEs with at least one edge | 373 | **822** |
| Distinct CVE→technique pairs | 658 | **1,682** |
| 20% holdout | ~75 | **~164** |

The 1,682 pairs by strongest column: 425 primary, 233 secondary, 254 exploitation, 770
uncategorized. `Exploitation Technique` is arguably the column most relevant to "how would
an attacker exploit this", so it sits level with secondary impact rather than below it.

**Consequences:**
- An uncategorized edge says less about how the CVE relates to the technique, which is what
  its 0.25 weight encodes. Traversal ranks it below every classified edge.
- The holdout must keep each technique's column (#36), so results can also be reported on
  the impact-only subset. If a configuration only wins on uncategorized links, that subset
  shows it.
- All four columns are now required. A renamed upstream column fails loudly instead of
  silently dropping more than half the ground truth.
- `Uncategorized` carries 23 malformed tokens upstream: trailing dots (`T1078.003.`), typos
  (`T11190`, `TT1565`) and ICS-style ids (`T828`). They are counted as skipped, not guessed
  at. Recovering the trailing-dot ones would be a separate, deliberate change.

---

### D22 — Link prediction and answering over known links are separate tables

**Spec says:** one ablation table, rows A–E.

**We do:** two tables over the same rows (#29). Table 1 is link prediction: given a held-out
CVE's description, rank the techniques it enables, scored with `recall@k` and `mrr`. Table
2 is answering over known links: return the cited chain for a CVE whose links are in the
graph, scored with `path_correct` and `groundedness`.

**Why:** under `--eval-mode` a held-out CVE has no `ENABLES` edges, so traversal from it
reaches nothing. Scoring that as question answering would really be scoring a guess at a
missing link. Folding both into one table also changed more than one variable between rows
(B → C added traversal and changed anchor resolution), so no gap could be attributed to the
graph.

**Consequences:**
- The headline claim ("vector RAG X%, graph Y%") comes from Table 1 only.
- Within a table, the query text and anchor resolution are identical across rows; each row
  changes one component.
- Both a naive and a strong technique-filtered vector baseline are reported (#38, #39), so
  the graph is measured against the best text-only system.
- About twice the evaluation work. Table 2 needs the answer and citation layer (#63, #64)
  before it can be filled.

---

### D23 — RLHF and knowledge trees: only the parts that need no fine-tuning or LLM-built index

**Spec says:** no fine-tuning, no GPU (spec "Deliberately NOT needed"). Both were proposed as
additions.

**We do:**

- **Knowledge graph and knowledge tree:** both already exist. The graph is the product. The
  tactic → technique → sub-technique tree is stored as `BELONGS_TO` and `SUBTECHNIQUE_OF`.
  The only missing piece is *using* the tree: a parent-level Hit@k reported beside the
  strict one, never in its place, and tree-grouped output (#93).
- **RLHF:** only the human-feedback half. Analysts rate answers. The ratings supply the
  human-labelled sample for semantic support (#76), and pairwise preferences on **dev
  queries only** choose among retrieval settings, which are then frozen into `config.py`
  (#92). No model weights change.
- **Not doing:** reward models, PPO, DPO or any fine-tuning; RAPTOR-style trees of
  LLM-written summaries.

**Why:** fine-tuning breaks the spec's no-GPU, no-fine-tuning line, and a trained model
would undercut what the project shows: deterministic retrieval with cited sources. LLM
summary nodes put model output into the index, so configs A–D would no longer be
deterministic or reproducible offline, and `ingest/` and `retrieval/` would need an LLM.
Both feedback uses keep A–D deterministic, because tuned values are frozen constants
chosen on dev data.

**Consequences:**
- #92 and #93 are optional and start only after the Release milestone, together with #89–#91.
- Feedback on a held-out CVE is refused when it is written, so the human loop cannot tune
  against the holdout.
- Real RLHF or fine-tuning would need a new decision amending the spec first. It is not
  planned.

---

### D24 — Table 2 is also scored without an LLM, on multi-hop questions

**Spec says:** one ablation table. D22 split it into link prediction (Table 1) and answering
over known links (Table 2), with Table 2 scored by `path_correct` and `groundedness` once
generation exists.

**We do:** add a fixed set of multi-hop questions built from observed edges: the mitigations,
actor groups and tactics reachable from a CVE through its techniques (#95). Rows A–D are
scored on it with the same Hit@k, Recall@k and MRR as Table 1. No LLM is involved.

**Why:** Table 1 is the task where the graph can help least. A held-out CVE has no edges, so
the graph can only re-rank what text search proposes, and a loss there says little about
the project's actual thesis: that graph retrieval wins on relational, multi-hop questions.
Until now, nothing measured that thesis before generation (#63, #64) existed.

**Consequences:**
- The gold answers come from the same MITRE relationships the graph is built from. The claim
  is limited to "graph retrieval finds relational answers vector search misses", and the
  README says so.
- `CHAINS_TO` never contributes to a gold answer, because it is inferred (D19).
- Questions keep their CVE's split. Tuning uses dev questions, and reported numbers use
  holdout-CVE questions.

---

### D25 — v1 is a measured study: the agent loop moves to after release

**Spec says:** a Graph-RAG threat-intelligence agent, rows A–E.

**We do:**
- The README presents ThreatLens as a measured study of when graph retrieval beats vector
  RAG, built on threat intelligence.
- The agent re-query loop (#51) moves to after the Release milestone, and row E is
  recorded as **not run** for v1. Cited answers (#62, #63, #64) stay, because Table 2 needs
  them.
- Every row is reported on both the full ground truth and the impact-only subset.
- Row A has a due date: 10 January 2027.

**Why:** as a product, ThreatLens would compete with MITRE's own tools and lose. As a study it
is original, and any honest outcome is a result. The agent adds cost, an LLM dependency and
evaluation complexity, and it doesn't support the core claim. The phase plan already ranked
it the first thing to cut. 770 of the 1,682 ground-truth pairs are `Uncategorized` (D21), so a
gain that appears only on the full set has to be visible as such. The main branch went from
18 November to mid-December without a measured number, so the first number gets a date.

**Consequences:**
- The README intro no longer promises to predict "what an attacker does next". That rests on
  inferred `CHAINS_TO` edges, which D19 says must not be presented as observed sequences.
- The roadmap (#56) lists #51 under optional work. Reviving it needs rows A–D measured first.

---

### D26 — Dense search is exact, and queries carry no instruction prefix

**Phase 3 said:** rank with the HNSW cosine index, and check with `EXPLAIN` that it is used.

**We do:** score every chunk and rank nodes by their best one (#38). Queries are encoded as
given, without the instruction prefix BGE models accept. Both hold for every row.

**Why:** HNSW is approximate. Its results depend on the order the index was built in and on
`ef_search`, so a rebuild could move the baseline with no change to the code. The ATT&CK graph
has 1,839 chunks, and scanning all of them took about 15 ms. The BGE model card recommends the
prefix for short queries against long passages and says v1.5 loses only slightly without it. Our
main query is a CVE description, which is itself a passage.

**Consequences:**
- The scan grows with the number of chunks. If it ever dominates latency, the index has to be
  introduced for every row at once.
- The prefix was not measured here. It may be compared on dev queries before the settings are
  frozen, and any change applies to every row.
- The HNSW index stays in `schema.sql`, unused by ranking.

---

### D27 — The strong baseline filters to the kind asked for, and B builds on it

**Spec says:** rows A–E, with B adding BM25 to A.

**We do:** add row A′ between them (#39): the same search as A, restricted to the query's
`target_kind`. B, C and D keep that filter.

**Why:** if B built on A, the step from B to C would add two things, the graph and a narrower
set of candidates, and the second is free. With the filter already in B, that step measures the
graph. The filter follows the question instead of always meaning techniques, because the
multi-hop questions (#95) ask for mitigations, groups and tactics. A technique filter would
score zero on those by construction, and the graph would win against nothing.

**Consequences:**
- A is the only row that ranks every kind of node. Filtering while scoring instead would make A
  and A′ the same row, so scoring never filters.
- A′ is told which kind of answer is wanted. That is fair, because every later row is too.
- If A′ comes close to the graph rows, that is the finding, and it is reported.

---

### D28 — BM25 gives common words no weight, and rankings are fused whole

**Library default:** `rank-bm25` gives a word found in more than half of the texts a quarter of
the average weight (`epsilon = 0.25`).

**We do:** set `epsilon = 0`, so such a word counts for nothing (#47). Reciprocal rank fusion
takes the complete dense and lexical rankings, and the result is cut to `limit` at the end.

**Why:** the default puts a step in the wrong place. On the ATT&CK chunks the average weight is
6.25, so "the" would get 1.56, while "adversaries", found in just under half of them, gets 0.33.
With zero, weights only fall as a word gets more common, and no stopword list has to be chosen.
Cutting each ranking before fusing adds a setting that changes results: a node's fused score
would depend on how long a ranking was asked for, and so would hit@5.

**Consequences:**
- `k1` and `b` stay at the library's defaults. If they are tuned, that happens on dev queries.
- Fusing whole rankings costs about 2 ms here, so there is no reason to cut them.

---

### D29 — Reranking reorders the candidates; it does not cut the ranking to 12

**Design said:** rerank the top ~50 fused candidates and keep the top 12 as the evidence set.

**We do:** row D reranks the first `rerank_candidates` (50) with `BAAI/bge-reranker-base`,
pinned to a commit, and returns the ranking at the same `limit` as every other row (#59). The
top 12 (`evidence_top_n`) are chosen when evidence is picked for an answer, outside `retrieve`.
A `limit` above `rerank_candidates` is refused.

**Why:** reciprocal rank and hit@k depend on how long the ranking is, so a 12-long row D could
not be compared with a 50-long row C. Past the reranked nodes there is no reranker score;
appending them in their old order would put two scales in one ranking, and dropping them
would shorten it.

**Consequences:**
- A node below the first 50 can never be lifted by the reranker. Row D's recall@50 equals the
  row it builds on, and only the order within the top 50 changes.
- A node scores as its best chunk, as in dense and keyword search, so the reranker scores every
  chunk of every candidate. That is its cost on a CPU, and the latency report (#58) shows it.
- Scores are the model's raw output, not the sigmoid, which rounds clearly irrelevant texts to
  equal numbers and turns their order into a tie broken by node id.
