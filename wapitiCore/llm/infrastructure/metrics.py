"""Bounded-cardinality Prometheus metrics for LLM-assisted scans."""

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, start_http_server


class LlmMetrics:
    def __init__(self, registry: CollectorRegistry | None = None):
        self.registry = registry or CollectorRegistry()
        self.generation_operations = Counter(
            "wapiti_llm_generation_operations_total",
            "Logical payload-generation operations.",
            registry=self.registry,
        )
        self.api_attempts = Counter(
            "wapiti_llm_api_attempts_total",
            "Provider HTTP attempts.",
            registry=self.registry,
        )
        self.provider_errors = Counter(
            "wapiti_llm_provider_errors_total",
            "Provider errors by bounded category.",
            ["category"],
            registry=self.registry,
        )
        self.generation_latency = Histogram(
            "wapiti_llm_generation_latency_seconds",
            "Payload-generation latency.",
            registry=self.registry,
        )
        self.candidates = Counter(
            "wapiti_llm_candidates_total",
            "Generated, accepted, rejected, duplicate, or executed candidates.",
            ["outcome"],
            registry=self.registry,
        )
        self.cache_operations = Counter(
            "wapiti_llm_cache_operations_total",
            "Bounded generation-cache hits and misses.",
            ["outcome"],
            registry=self.registry,
        )
        self.budget_exhaustions = Counter(
            "wapiti_llm_budget_exhaustions_total",
            "Generation operations stopped by a bounded budget.",
            ["budget"],
            registry=self.registry,
        )
        self.scan_lifecycle = Gauge(
            "wapiti_scan_lifecycle",
            "Current scan lifecycle state: 1 while running, 0 otherwise.",
            registry=self.registry,
        )

    def record_generation(self, elapsed: float):
        self.generation_operations.inc()
        self.generation_latency.observe(elapsed)

    def record_outcome(self, outcome: str, count: int = 1):
        self.candidates.labels(outcome=outcome).inc(count)

    def record_provider_error(self, category: str):
        self.provider_errors.labels(category=category).inc()

    def record_cache(self, outcome: str):
        self.cache_operations.labels(outcome=outcome).inc()

    def record_budget(self, budget: str):
        self.budget_exhaustions.labels(budget=budget).inc()


def serve_metrics(metrics: LlmMetrics, address: str, port: int):
    """Expose a registry for a long-lived laboratory process."""
    start_http_server(port, addr=address, registry=metrics.registry)
