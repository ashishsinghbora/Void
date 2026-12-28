"""
benchmarks/soak_test.py - Configurable 24-Hour Unattended Daemon Stability Benchmark (Issue #12).

Simulates realistic daemon workloads over a configurable duration (default 86400s / 24h)
while monitoring:
- Process health and exception/crash capture
- Memory usage (VmRSS + tracemalloc heap)
- CPU time usage
- Event-loop heartbeat latency & stall detection
- SQLite database integrity (`PRAGMA integrity_check`)
- Cache size bounds
- Simulated transient network failures and recovery paths

Exports final report as JSON or CSV.
"""

import argparse
import asyncio
import csv
import gc
import json
import os
import resource
import sys
import tempfile
import time
import tracemalloc
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

from agents.react_agent import AutonomousReActAgent
from core.event_bus import EventBus
from core.lru_cache import BoundedLRUCache
from security.rate_limiter import SessionTimeoutManager, TokenBucketRateLimiter
from storage.repository import ConversationRepository, ExecutionLogRepository
from storage.sqlite_db import SQLiteDatabase
from telegram.utils.safe_telegram import safe_send_message
from tools.registry import global_tool_registry


def _current_rss_mb() -> float:
    if os.path.exists("/proc/self/status"):
        try:
            with open("/proc/self/status", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        return round(int(line.split()[1]) / 1024.0, 3)
        except Exception:
            pass
    usage = resource.getrusage(resource.RUSAGE_SELF)
    kb = usage.ru_maxrss / 1024.0 if sys.platform == "darwin" else float(usage.ru_maxrss)
    return round(kb / 1024.0, 3)


def _check_db_integrity(db: SQLiteDatabase) -> bool:
    try:
        rows = db.execute_query("PRAGMA integrity_check;")
        return bool(rows) and str(rows[0][0]).lower() == "ok"
    except Exception:
        return False


async def run_soak_test(
    duration_seconds: float = 86400.0,
    cycle_interval_seconds: float = 0.05,
    sample_interval_seconds: float = 60.0,
    stall_threshold_seconds: float = 10.0,
    cache_capacity: int = 256,
    max_cycles: Optional[int] = None,
) -> Dict[str, Any]:
    """Runs the unattended soak benchmark asynchronously and returns structured metrics."""
    started_tracing = not tracemalloc.is_tracing()
    if started_tracing:
        tracemalloc.start()

    start_mono = time.monotonic()
    deadline = start_mono + max(0.05, float(duration_seconds))
    cpu_start = time.process_time()

    samples: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    network_failures_simulated = 0
    network_recoveries = 0
    cycles = 0
    max_loop_lag_ms = 0.0
    stalls_detected = 0
    db_healthy = True
    last_sample_mono = start_mono - sample_interval_seconds

    try:
        with tempfile.TemporaryDirectory(prefix="void_soak_") as tmpdir:
            db = SQLiteDatabase(db_path=os.path.join(tmpdir, "soak.db"))
            convo_repo = ConversationRepository(db=db)
            log_repo = ExecutionLogRepository(db=db)
            agent = AutonomousReActAgent()
            agent._llm_agent = None
            agent._convo_repo = convo_repo
            agent._log_repo = log_repo

            bus = EventBus()
            cache = BoundedLRUCache(capacity=cache_capacity)
            limiter = TokenBucketRateLimiter(rate_per_second=100.0, capacity=100)
            sessions = SessionTimeoutManager(timeout_seconds=120)
            mock_bot = MagicMock()

            while time.monotonic() < deadline and (max_cycles is None or cycles < max_cycles):
                cycles += 1
                iter_start = time.monotonic()
                try:
                    # 1. Event-loop heartbeat check
                    loop_t0 = time.monotonic()
                    await asyncio.sleep(cycle_interval_seconds)
                    lag_s = max(0.0, (time.monotonic() - loop_t0) - cycle_interval_seconds)
                    max_loop_lag_ms = max(max_loop_lag_ms, lag_s * 1000.0)
                    if lag_s > stall_threshold_seconds:
                        stalls_detected += 1

                    # 2. Simulate Telegram event + periodic transient network failure recovery
                    uid = f"soak_user_{cycles % 20}"
                    limiter.allow_request(uid)
                    sessions.touch_session(uid)
                    if cycles % 10 == 0:
                        network_failures_simulated += 1
                        mock_bot.send_message.side_effect = ConnectionError("simulated transient network drop")
                        res = safe_send_message(mock_bot, 42, f"soak-drop-{cycles}")
                        mock_bot.send_message.side_effect = None
                        recovered = safe_send_message(mock_bot, 42, f"soak-recover-{cycles}")
                        if res is None and recovered is not None:
                            network_recoveries += 1
                    else:
                        safe_send_message(mock_bot, 42, f"soak-{cycles}")

                    # 3. Event-bus, cache, tool, DB, agent workloads
                    q = bus.subscribe(max_depth=8)
                    bus.publish("soak_tick", {"cycle": cycles})
                    try:
                        q.get_nowait()
                    except Exception:
                        pass
                    bus.unsubscribe(q)

                    cache.put(f"soak_{cycles}", {"c": cycles})
                    global_tool_registry.execute("get_battery_status")
                    agent.run(f"check battery {cycles}", session_id="soak_session")
                    convo_repo.add_message("soak_session", "user", f"msg {cycles}")
                    log_repo.log_step("soak_session", cycles, "soak_tick", {"c": cycles}, "ok", "COMPLETED", 0.5)

                    if cycles % 25 == 0:
                        limiter.prune_stale(max_idle_seconds=0.0)

                    # 4. Periodic health sampling
                    now_mono = time.monotonic()
                    if (now_mono - last_sample_mono) >= sample_interval_seconds or cycles == 1:
                        gc.collect()
                        heap_cur, heap_peak = tracemalloc.get_traced_memory()
                        db_ok = _check_db_integrity(db)
                        db_healthy = db_healthy and db_ok
                        samples.append({
                            "elapsed_s": round(now_mono - start_mono, 3),
                            "cycles": cycles,
                            "rss_mb": _current_rss_mb(),
                            "heap_mb": round(heap_cur / (1024.0 * 1024.0), 4),
                            "heap_peak_mb": round(heap_peak / (1024.0 * 1024.0), 4),
                            "cpu_s": round(time.process_time() - cpu_start, 4),
                            "cache_size": len(cache),
                            "max_loop_lag_ms": round(max_loop_lag_ms, 2),
                            "db_integrity_ok": db_ok,
                            "errors": len(errors),
                        })
                        last_sample_mono = now_mono

                    iter_elapsed = time.monotonic() - iter_start
                    if iter_elapsed > stall_threshold_seconds:
                        stalls_detected += 1
                except Exception as exc:
                    errors.append({
                        "cycle": cycles,
                        "type": type(exc).__name__,
                        "message": str(exc)[:300],
                    })

            # Final integrity check & sample
            final_db_ok = _check_db_integrity(db)
            db_healthy = db_healthy and final_db_ok
            gc.collect()
            heap_cur, heap_peak = tracemalloc.get_traced_memory()
            final_sample = {
                "elapsed_s": round(time.monotonic() - start_mono, 3),
                "cycles": cycles,
                "rss_mb": _current_rss_mb(),
                "heap_mb": round(heap_cur / (1024.0 * 1024.0), 4),
                "heap_peak_mb": round(heap_peak / (1024.0 * 1024.0), 4),
                "cpu_s": round(time.process_time() - cpu_start, 4),
                "cache_size": len(cache),
                "max_loop_lag_ms": round(max_loop_lag_ms, 2),
                "db_integrity_ok": final_db_ok,
                "errors": len(errors),
            }
            samples.append(final_sample)
            db.close()

        passed = (
            db_healthy
            and len(errors) == 0
            and stalls_detected == 0
            and network_recoveries == network_failures_simulated
        )
        return {
            "passed": passed,
            "duration_target_s": duration_seconds,
            "elapsed_s": round(time.monotonic() - start_mono, 3),
            "cycles": cycles,
            "cpu_seconds": round(time.process_time() - cpu_start, 4),
            "max_loop_lag_ms": round(max_loop_lag_ms, 2),
            "stalls_detected": stalls_detected,
            "db_integrity_ok": db_healthy,
            "network_failures_simulated": network_failures_simulated,
            "network_recoveries": network_recoveries,
            "error_count": len(errors),
            "errors": errors,
            "samples": samples,
        }
    finally:
        if started_tracing:
            tracemalloc.stop()


def export_report(report: Dict[str, Any], output_path: str, fmt: str = "json") -> None:
    os.makedirs(os.path.dirname(os.path.abspath(output_path)) or ".", exist_ok=True)
    if fmt == "csv":
        samples = report.get("samples", [])
        fieldnames = list(samples[0].keys()) if samples else [
            "elapsed_s", "cycles", "rss_mb", "heap_mb", "heap_peak_mb",
            "cpu_s", "cache_size", "max_loop_lag_ms", "db_integrity_ok", "errors",
        ]
        with open(output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(samples)
    else:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
            f.write("\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Void unattended daemon soak-test benchmark")
    parser.add_argument("--duration-seconds", type=float, default=86400.0)
    parser.add_argument("--cycle-interval", type=float, default=0.5)
    parser.add_argument("--sample-interval", type=float, default=60.0)
    parser.add_argument("--stall-threshold", type=float, default=10.0)
    parser.add_argument("--max-cycles", type=int, default=None)
    parser.add_argument("--format", choices=["json", "csv"], default="json")
    parser.add_argument("--output", type=str, default=None)
    args = parser.parse_args()

    report = asyncio.run(
        run_soak_test(
            duration_seconds=args.duration_seconds,
            cycle_interval_seconds=args.cycle_interval,
            sample_interval_seconds=args.sample_interval,
            stall_threshold_seconds=args.stall_threshold,
            max_cycles=args.max_cycles,
        )
    )
    if args.output:
        export_report(report, args.output, fmt=args.format)
    print(json.dumps({k: v for k, v in report.items() if k != "samples"}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
