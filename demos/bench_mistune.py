"""Honest tracemalloc-OFF benchmark comparing mistune 3.x vs mistune-rs."""

from __future__ import annotations

import statistics
import time

import mistune
import mistune_rs

SAMPLE_SECTION = """# Release Architecture & Migration Guide

This document summarizes **high-throughput** Markdown rendering for *RAG ingestion*,
~~legacy regex parsers~~, and `pulldown-cmark` state-machine pipelines.

## Key Capabilities

- Zero-backtracking linear parsing (`O(n)` worst case)
- Safe URL filtering against [example links](https://example.com/docs?ref=bench)
- Inline code like `cargo test --release` and **nested *emphasis***

| Workload | Input Size | Notes |
| --- | ---: | --- |
| Chat turn | 2 KB | Single LLM response |
| API doc | 50 KB | Technical reference |
| RAG batch | 200 docs | Multi-core `render_batch` |

> Note: Always measure with `tracemalloc` disabled so Python timings stay honest.

```python
def render_all(docs: list[str]) -> list[str]:
    return mistune_rs.render_batch(docs)
```
"""


def make_doc(target_bytes: int) -> str:
    reps = max(1, target_bytes // len(SAMPLE_SECTION) + 1)
    return (SAMPLE_SECTION + "\n") * reps


def bench_median_ms(fn, rounds: int = 15, warmup: int = 3) -> float:
    for _ in range(warmup):
        fn()
    times = []
    for _ in range(rounds):
        t0 = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t0) * 1000.0)
    return statistics.median(times)


def main() -> None:
    plugins = ["table", "strikethrough", "url"]
    py_md = mistune.create_markdown(plugins=plugins)
    rs_md = mistune_rs.create_markdown(plugins=plugins)

    doc_2kb = make_doc(2_000)
    doc_50kb = make_doc(50_000)
    doc_500kb = make_doc(500_000)
    rag_200 = [make_doc(4_000) for _ in range(200)]

    cases = [
        ("Single 2 KB doc", lambda: py_md(doc_2kb), lambda: rs_md(doc_2kb), 30),
        ("Single 50 KB doc", lambda: py_md(doc_50kb), lambda: rs_md(doc_50kb), 15),
        ("Single 500 KB doc", lambda: py_md(doc_500kb), lambda: rs_md(doc_500kb), 5),
        (
            "RAG batch (200 x 4 KB)",
            lambda: [py_md(d) for d in rag_200],
            lambda: rs_md.render_batch(rag_200),
            7,
        ),
    ]

    print(f"mistune {mistune.__version__} vs mistune-rs {mistune_rs.__version__} (tracemalloc=OFF)")
    print(f"{'Workload':<26} {'mistune (ms)':>14} {'mistune-rs (ms)':>16} {'Speedup':>10}")
    print("-" * 70)
    for name, py_fn, rs_fn, rounds in cases:
        py_ms = bench_median_ms(py_fn, rounds=rounds)
        rs_ms = bench_median_ms(rs_fn, rounds=rounds)
        speedup = py_ms / rs_ms if rs_ms > 0 else float("inf")
        print(f"{name:<26} {py_ms:>14.3f} {rs_ms:>16.3f} {speedup:>9.1f}x")


if __name__ == "__main__":
    main()
