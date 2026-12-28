# Void Benchmarks

Reproducible performance and stability benchmarks for Void's persistent daemon.

## Memory Growth Benchmark (`benchmarks/memory_benchmark.py`)

Runs a warmup phase followed by repeated iterations across:
- Telegram message dispatch (`safe_send_message`, rate limiter, session manager)
- `AutonomousReActAgent` heuristic execution
- `ToolRegistry` hardware simulation
- SQLite `ConversationRepository` and `ExecutionLogRepository` transactions
- `EventBus` publish/subscribe cycles
- `BoundedLRUCache` eviction cycles
- `ModelManager` catalog inspection

Measurements recorded in JSON output:
- Current process RSS (`VmRSS` from `/proc/self/status`, fallback `ru_maxrss`)
- Traced Python heap current/peak (`tracemalloc`)
- GC-tracked Python object counts
- Bounded cache size

### Run locally

```bash
python3 -m benchmarks.memory_benchmark --warmup 10 --iterations 100 --output memory_report.json
```

### CI validation

`tests/test_memory_benchmark.py` runs a short, deterministic workload with conservative thresholds to catch unbounded growth without flaky failures on shared CI runners.
