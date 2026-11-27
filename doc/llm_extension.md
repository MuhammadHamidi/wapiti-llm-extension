# Optional LLM payload generation

This repository adds an opt-in OpenRouter integration for supplementary vulnerability
candidate generation. Native Wapiti behavior is the control condition: it remains
the first payload sequence, and its detection, confirmation, and reporting code is not
replaced.

## Architecture

The framework-independent contracts are in `wapitiCore/llm/contracts.py`. Context
sanitization is in `context.py`, and provider-output validation is in `validation.py`.
`service.py` owns eligibility, bounded calls, an in-flight deduplicating cache, and safe
fallback. `infrastructure/openrouter.py` is the only OpenRouter adapter.

Prompts are versioned Jinja2 templates under
[`wapitiCore/llm/prompts/`](../wapitiCore/llm/prompts/), organized by vulnerability and
version:

- `sqli/v1`
- `xss/v1`
- `xxe/v1`
- `ssrf/v1`

Each version contains separate system and candidate templates plus scenario-hint data.
Prompt selection is explicit in `PromptRenderer`; vulnerability modules remain responsible
for their own candidate schema, local validation, execution, and confirmation.

SQLi candidates must carry Wapiti-compatible `mode`, `platform`, `section`, and
`injected_suffix` metadata. Boolean candidates additionally require a `pair_id` and both
sections of every pair. XSS candidates are used only after Wapiti has observed a reflection
and must identify the observed context and an `injection_type`. Native `Mutator` and
confirmation routines remain responsible for HTTP execution and findings.

## Configuration

LLM generation is disabled unless `--llm-enabled` is provided. `--llm-disabled` is an
explicit mutually exclusive form of the default. Enabling requires both
`OPENROUTER_API_KEY` and `WAPITI_LLM_MODEL`; no model is assumed.

Configuration is read from environment variables after CLI mode selection. See
[`.env.example`](../.env.example) for all bounded settings. Credentials are never read
from request context and should be supplied at runtime, not baked into images.

Provider failures, timeouts, malformed output, rate limits, empty output, and exhausted
budgets return control to native payload generation. Cancellation is propagated.

## Observability and artifacts

`prometheus-client` metrics use only bounded labels such as outcome and error category.
Payloads, URLs, parameter names, and raw provider errors are not labels. The
`ArtifactWriter` stores detailed per-run JSON outside Prometheus; its schema starts with
`schema_version`, `completed_at`, and a caller-provided lifecycle status.

Each run writes two files under `WAPITI_LLM_ARTIFACT_DIRECTORY`:

- `<run-id>.json`: final lifecycle summary and duration.
- `<run-id>.jsonl`: one record per lifecycle or generation event. Generation records
  include the sanitized request context, attack type, model identifier, compact provider
  response metadata, accepted candidate metadata, validation reasons, failure category,
  and latency. Reasoning fields and other provider-only response details are excluded;
  API keys and authorization headers are never written. Request values are sanitized
  before they reach the provider or artifact file.

Structured output constrains the assistant `content` field to JSON; it does not disable
a model's separate reasoning channel. Wapiti therefore sends OpenRouter's
`reasoning: {"enabled": false}` by default. This disables reasoning generation rather
than merely removing reasoning from the response. Set
`WAPITI_LLM_DISABLE_REASONING=false` only for models where reasoning is intentionally
wanted. The default output budget is 1024 tokens and can be bounded with
`WAPITI_LLM_MAX_OUTPUT_TOKENS`.

The Compose setup sets this directory to `/root/llm-artifacts`, which is mounted to the
host `./llm-artifacts` directory. If an older container was used, recreate it after
changing the configuration:

```sh
docker compose down
docker compose up --build --force-recreate
```

To inspect the records:

```sh
Get-ChildItem .\llm-artifacts
Get-Content .\llm-artifacts\<run-id>.jsonl
```

On Linux/macOS, use `ls llm-artifacts` and `cat llm-artifacts/<run-id>.jsonl`.

The included dashboard is useful for long-lived laboratory runners. A short-lived scan
can finish before a Prometheus scrape, so experiment comparisons must use durable JSON
artifacts as the source of truth.

## Candidate selection: XXE and SSRF

The current module investigation favors XXE as the first next integration:

- `mod_xxe.py` uses fixed whole-document payloads from `xxePayloads.ini`.
- It selects XML-capable requests and multipart bodies, then confirms using response
  markers or the scanner-owned out-of-band callback.
- The plausible gap is adapting a safe entity declaration to an existing XML/SOAP
  document, not replacing the confirmation logic.

The local XXE fixture at `/xxe-wrapped` is intentionally safe and deterministic. It
requires the existing `<request>` wrapper and a local `XXE-LAB-MARKER` fixture. Native
Wapiti's complete-document payloads should establish the baseline; no real file path,
metadata service, or arbitrary callback is used.
For a local LLM run, pass `--external-endpoint http://lab-target:8000/`; otherwise
the default Wapiti OOB endpoint is used and the candidate cannot be confirmed by the
local fixture.

The bounded live XXE run used one call and no retries. The provider returned an
accepted wrapper-preserving candidate, Wapiti confirmed the marker, and the JSONL
artifact recorded a `candidate_execution` event with the executed request URL and
confirmation status. The XXE report persistence contract now maps `XxeFinding` to
the standard `vulnerability` payload type, so confirmed findings are included in
JSON reports. The native baseline remains a confirmed miss for this fixture.

SSRF is a secondary candidate. `mod_ssrf.py` already uses an out-of-band callback and
authoritative callback verification. LLM assistance would only be justified for
structured URL adaptations such as JSON/XML wrappers or encoded URL fields; it must
never choose the destination or decide whether a callback proves SSRF.

### Real vulnerable application validation

WebGoat `v2023.8` was run locally from the pinned image digest
`sha256:01672eb9aeba60d042ae1131d6de683b98fa64e9da60fa5d3daad2642a6795dd`.
After authenticating, the XXE lesson was reachable at `XXE.lesson` and exposed
three challenge actions: `xxe/simple`, `xxe/content-type`, and `xxe/blind`.
Authenticated XML submissions to those actions reached the application and returned
HTTP 500 responses, confirming the lesson was active.

The Docker Wapiti scan used the authenticated session cookie and reached the lesson
page, but crawled only one URL and reported no XXE finding. The challenge forms use
JavaScript `prepareData` handlers and inputs without named HTML parameters, so the
current crawler does not enqueue the vulnerable POST actions. This is a genuine
real-application coverage limitation; the result must not be interpreted as proof
that WebGoat's XXE lesson is safe or that native XXE detection works there.

Existing Docker candidates considered include XXELab, WaykoDev/xxe-labs, OWASP
VulnerableApp, Vulhub, and SSRF-lab. They require separate verification of current
image availability, pinning, licensing, and exact Wapiti request coverage. The
version-controlled local laboratory remains the reproducible fallback when a candidate
does not provide a deterministic request and confirmation contract.

### Additional Docker lab results

The following candidates were tested locally without LLM calls:

| Candidate | Image result | Wapiti suitability |
|---|---|---|
| Vulhub PHP XXE | `vulhub/php-xxe:latest`, digest `sha256:9f84609f...` | Rejected as standalone. The image metadata requires the Vulhub Compose environment; the standalone container has an empty Apache document root and returns HTTP 403. |
| NeuraLegion XXELab | `neuralegion/xxelab:latest`, digest `sha256:a53fbaae...` | Real XXE application, but the page submits raw XML through JavaScript `XMLHttpRequest` to `process.php`. Wapiti crawled two resources and did not reach the raw XML action. |
| BrightSec Python XXE | `brightsec/python-xxe:vulnserver`, digest `sha256:6a5c901c...` | Rejected as standalone. Its entrypoint requires companion AWS-metadata and attacker-server containers and declares no exposed HTTP port. |
| XXEServ | `4armed/xxeserv:1.0.0`, digest `sha256:056824e5...` | Rejected for HTTP scanning. It is an FTP/OOB listener on port 2121, not a crawlable web application. |
| Flask XXE app | `salahdinjemal/xxe_vuln_app:latest`, digest `sha256:c7cea296...` | Suitable. The root route accepts a conventional raw XML POST and uses `lxml` with entity resolution enabled. Native Wapiti detected one XML External Entity finding in `flask-xxe-native.json`. |

The Flask result is a valid real-image smoke test for Wapiti’s existing native XXE
behavior, not an LLM improvement case: its raw XML endpoint is already covered by
Wapiti’s native whole-document payloads. The image is published for educational
testing, runs a Flask development server, and was used only on loopback. Its latest
tag is mutable and the recorded digest should be pinned for reproduction. Docker
reported that the image was built for `linux/arm64` while the test host is
`linux/amd64`; a platform-native rebuild or an explicitly recorded emulation run is
recommended for long-term benchmark use.

## Local laboratory

The default Compose scan uses the version-controlled local target in [`lab/`](../lab/).
It contains one deliberately vulnerable SQLi endpoint (`/product?id=1`) and one
reflected-XSS endpoint (`/search?q=notebook`). It is bound only to the internal
Compose network and must not be exposed publicly.

The benchmark inventory in [`experiments/ground_truth.json`](../experiments/ground_truth.json)
also covers quoted `LIKE` SQLi, parenthesized numeric SQLi, HTML attribute XSS, and
JavaScript-string XSS. These are hypotheses for LLM benefit, not predeclared wins:
native-only results must establish that the endpoint was reached and the vulnerability
was missed before a case is classified as an LLM opportunity.

Run the paired Docker benchmark from the repository root:

```powershell
python .\experiments\runner.py --repetitions 1
```

The runner invokes `docker compose run` for both modes, writes per-mode reports under
`experiment-artifacts`, and produces `summary.json` and `summary.csv`. Native-only
mode passes `--llm-disabled`; LLM-assisted mode passes `--llm-enabled`. The report
uses explicit states such as `confirmed_by_wapiti`, `not_reported`, and `unavailable`.
It does not count generated or accepted candidates as executed or independently
verified findings.

Build and run the native-only Docker test:

```sh
docker compose down --remove-orphans
docker compose up --build --abort-on-container-exit --exit-code-from wapiti wapiti
```

The scanner uses `--llm-disabled`, writes `generated_report/native-lab.json`, and the
expected findings are:

- `SQL Injection`, parameter `id`, path `/product`
- `Reflected Cross Site Scripting`, parameter `q`, path `/search`

The run also writes a lifecycle artifact under `llm-artifacts/`. Native-only mode does
not call OpenRouter; its JSONL file contains only scan lifecycle events.

To run an enabled scan against the same local target later, supply runtime credentials
and a model without committing them:

```sh
docker compose run --rm wapiti \
  --url http://lab-target:8000/ --module sql,xss --llm-enabled \
  --format json --output /artifacts/llm.json
```

For the enabled command, provide `OPENROUTER_API_KEY` and `WAPITI_LLM_MODEL` with
`docker compose run -e` or a local ignored `.env` file. Do not commit `.env`.

If a provider returns no message content, Wapiti records an
`empty_provider_content` generation failure and continues with native payloads. This
is distinct from authentication (`authentication`) and rate-limit/transient
(`transient_provider`) failures, which are also recorded in the JSONL artifact.

Prometheus is available at `http://localhost:9090` and Grafana at
`http://localhost:3000`. The dashboard does not replace the report or artifact files.

## Reproducible comparisons

The comparison runner alternates native-only and enabled modes with a deterministic seed
and writes JSON/CSV summaries. Run it from an environment that can resolve the target
address; for this Compose network, the scanner command above is the authoritative
Docker-only smoke test. The runner enforces local/private targets. The default practical
comparison gives each scan the same wall-clock timeout. A request-equivalent comparison
must also configure identical scanner concurrency and an externally recorded request
budget; the current Wapiti attack modules do not expose one global request-budget hook,
so the runner does not claim request equivalence by default.
