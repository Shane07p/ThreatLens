# Retrieval pipeline

Six stages. Stage 2 is the differentiator — it is the thing naive vector RAG cannot do.

## The interface

Configs A–D all go through one function in `retrieval/pipeline.py`, and only `config` changes
between rows. Today it runs configs A, A′ and B, and the reranking that D adds to C. Each
later component adds its own switch to
`RetrievalConfig`, and anything it has to load to `Resources`.

```python
retrieve(conn, query: RetrievalQuery, config: RetrievalConfig, resources: Resources)
    -> RetrievalResult      # ranking, anchors, stages
```

- **Ranking:** best first, one entry per node, ties in byte order of the node id. `limit` is
  the same for every row of a table, because MRR depends on the length of the ranking.
- **Exclusions apply before the cut to `limit`**, so they never shorten a ranking. A query's
  own CVE is always excluded.
- **`retrieval/` never opens the holdout.** The harness passes in `hidden_cves`: the CVEs whose
  `ENABLES` edges may not be walked, and which may not be anchors because without those edges
  they lead nowhere. For link prediction that includes the query's own CVE, on dev too. Dev CVEs
  keep their edges, so a graph config could otherwise read the answer while it is being tuned.
- **No silent fallback.** A graph config that finds no anchor returns an empty ranking, which
  scores as a miss.
- **`None` means "not used".** `path` and `anchors` are `None` when no graph was involved. Empty
  `anchors` means the config looked and found none.
- **Stages** record how many candidates came out of each step and how long it took. Timings are
  ignored when two results are compared, so a determinism check can use `==`.

Three choices hold for every row:

- **The embedding model is pinned to a commit** (`MODEL_REVISION` in `retrieval/embed.py`), so an
  upstream update cannot change a published number. Once downloaded, it loads without the network.
- **Dense search is exact.** It scans every chunk instead of using the HNSW index, whose results
  are approximate and change with how the index was built.
- **No BGE instruction prefix on queries.** The model card recommends it for short queries
  against long passages, and says v1.5 loses only slightly without it. Our main query is a CVE
  description, which is itself a passage.

## Stage 1 — Anchor resolution

Find the entry node(s) for a question.

- Regex first: `CVE-\d{4}-\d{4,}` → `cve:<id>`; `T\d{4}(\.\d{3})?` → `technique:<id>`;
  `M\d{4}` → mitigation; `G\d{4}` → actor.
- Exact name match on `nodes.name` (case-folded).
- Fallback: vector search over `node_chunks`, top-k, keep nodes above a similarity floor.

Return up to `MAX_ANCHORS` (default 3). Zero anchors is a real outcome — say
"no matching entity" rather than hallucinating one.

## Stage 2 — Graph traversal (the core)

`graph/traverse.py`, a budget-bounded level-by-level walk described in
[graph-schema.md](graph-schema.md).

Default expansion from a CVE anchor:

```
cve --ENABLES--> technique --BELONGS_TO--> tactic
                 technique --MITIGATED_BY--> mitigation
                 technique <--USES-- actor
                 technique --CHAINS_TO--> technique  (depth-limited)
```

Bounded by `max_depth=3` and `node_budget=200`. The traversal is direction-aware: `USES` is
traversed backwards from a technique to reach actors, so the traversal API takes
`(kind, direction)` pairs, not bare kind strings.

Output: a subgraph — node ids, the edges between them, and the shortest path from each node
back to an anchor. **The path is part of the evidence**, not a debugging artifact — it is
what the answer's "attack path" section renders and what multi-hop correctness is scored on.

## Stage 3 — Hybrid text retrieval

For nodes in the subgraph, retrieve supporting text.

- **Dense:** `bge-small-en-v1.5`, cosine over `node_chunks`, restricted to subgraph node ids.
  Node score = max over its chunks.
- **Lexical:** `rank-bm25` over the same restricted set. The index is built once at startup
  from `node_chunks` and passed in — rebuilding per query is the obvious performance trap.
  Node score = max over its chunks, as for dense. A node that shares no word is not ranked.
  Tokens are lower-cased words with ids such as `T1059.001` kept whole, with no stemming and no
  stopword list. `k1 = 1.5`, `b = 0.75`, `epsilon = 0` (D28).

Both are scoped to the subgraph. That scoping is *why* graph retrieval helps: it removes
lexically-similar-but-structurally-irrelevant nodes from contention before ranking.

## Stage 4 — Fusion + reranking

**Reciprocal Rank Fusion** over the dense and lexical rankings:

```
RRF(d) = Σ_r  1 / (k + rank_r(d))       k = 60
```

RRF over ranks, not scores — dense cosine and BM25 scores are not comparable and
normalizing them is a source of silent bugs. Both rankings are fused whole and cut to `limit`
afterwards, so asking for a shorter ranking never changes its order.

Then **cross-encoder rerank** the first `rerank_candidates` (default 50) with
`bge-reranker-base`, pinned to a commit like the embedding model (D29):

- A node scores as its best chunk, as in dense and keyword search, so every chunk of every
  candidate is scored. Scores are the model's raw output: the sigmoid rounds clearly
  irrelevant texts to equal numbers, which would turn their order into a tie.
- Reranking reorders; it never shortens the ranking. The ranking stays `limit` long, the
  same for every row, and `evidence_top_n` (default 12) is applied when evidence is chosen for
  an answer, outside `retrieve`. A `limit` above `rerank_candidates` is refused, because past
  the reranked nodes there is no reranker score to order by.
- The reranker is the slowest CPU component. Scores are cached by `(query, node_id)` in the
  loaded `Reranker`, so a repeated query costs nothing.

## Stage 5 — Agentic loop

`agent/graph.py`, a LangGraph `StateGraph`. The model drives what to retrieve next.

**Stages 1–4 above are configs A–D and must not import LangChain or LangGraph.** They are
deterministic and LLM-free, and they carry the headline claim. Only this stage — config E —
is a graph. See [decisions.md](decisions.md) D16.

Tools exposed to the model:

| Tool | Input | Returns |
|---|---|---|
| `resolve_anchor` | free text | candidate node ids + names + kinds |
| `traverse` | node_id, edge kinds, depth | subgraph nodes + edges + paths |
| `retrieve_text` | node_ids, query | ranked evidence passages with node ids |
| `get_node` | node_id | full record + source_url |

Tool descriptions state **when** to call, not just what the tool does — prescriptive
descriptions measurably improve triggering.

```python
from langchain.chat_models import init_chat_model
from langgraph.graph import StateGraph
from langgraph.prebuilt import ToolNode, tools_condition
from langgraph.checkpoint.sqlite import SqliteSaver

model = init_chat_model(settings.model, model_provider=settings.provider).bind_tools(TOOLS)

graph = StateGraph(AgentState)          # messages + tool_calls + evidence accumulators
graph.add_node("agent", call_model)
graph.add_node("tools", ToolNode(TOOLS))
graph.add_conditional_edges("agent", tools_condition)
graph.add_edge("tools", "agent")
app = graph.compile(checkpointer=SqliteSaver.from_conn_string("data/agent.db"))
```

Rules:
- Cap iterations — `app.invoke(..., {"recursion_limit": MAX_AGENT_STEPS})`, default 8. An
  uncapped graph is a billing incident.
- **Checkpointing is the reason this is a graph.** An eval sweep over ~160 holdout CVEs that
  dies at #140 resumes rather than restarting.
- Tool-call counts come from graph state, not from wrapping an SDK — the eval table reports
  them per config.
- Handle a refusal stop reason before reading content. On Anthropic this is a normal HTTP
  200, not an exception; this is a security-adjacent domain and it will happen.

Provider selection is a config change, not a code change — `init_chat_model` normalizes
messages and tool-calling across Anthropic, OpenAI, Gemini, Groq, and DeepSeek; Qwen and Kimi
go through `ChatOpenAI` with a `base_url`.

**Anthropic caveat:** verify the installed `langchain-anthropic` actually surfaces
`thinking={"type": "adaptive"}` and `output_config={"effort": "high"}`. If they are only
reachable through blind `model_kwargs`, use the `anthropic` SDK directly for that provider —
the `Provider` seam in `llm/` exists so that swap costs nothing in `agent/`. Never pass
`temperature`, `top_p`, `top_k`, or `budget_tokens`; all return 400 on `claude-opus-5`.

## Stage 6 — Grounded generation

Every claim carries a node id. The generation prompt states: answer only from the evidence
set; if the evidence does not support a claim, say so.

Post-check before returning (in `agent/graph.py`, not the prompt):
- Every citation marker resolves to a node id in the evidence set → else drop the sentence
  and log it.
- Citation coverage is computed and returned with the answer; the eval harness asserts it
  is 1.0.

## Config knobs

All in `config.py`, all overridable by env, all recorded in the eval run metadata:

```python
MAX_ANCHORS = 3
MAX_DEPTH = 3
NODE_BUDGET = 200
MIN_SHARED_ACTORS = 3       # CHAINS_TO support threshold
RRF_K = 60
RERANK_CANDIDATES = 50
EVIDENCE_TOP_N = 12
MAX_AGENT_STEPS = 8
```

Changing one of these invalidates the ablation table. Re-run the harness, don't hand-edit
the numbers.
