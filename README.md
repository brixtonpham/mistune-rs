# mistune-rs

Fast, O(n), DoS/XSS-hardened Rust drop-in replacement for Python's [`mistune`](https://github.com/lepture/mistune) v3, backed by [`pulldown-cmark`](https://docs.rs/pulldown-cmark), [`rayon`](https://docs.rs/rayon), and PyO3 (`abi3-py39`, `#![forbid(unsafe_code)]`).

## Features

- **Drop-in `mistune` v3 API**: `html()`, `markdown()`, `create_markdown(escape=, hard_wrap=, renderer='html'|'ast', plugins=...)`, `escape()`, `escape_url()`, and `patch()`/`unpatch()`.
- **15 built-in plugins**: `table`, `strikethrough`, `footnotes`, `task_lists`, `url`, `def_list`, `abbr`, `mark`, `insert`, `superscript`, `subscript`, `math`, `spoiler`, `formatting`, `speedup`.
- **GIL-released Rayon `render_batch(list[str])`**: multi-core parallel Markdown-to-HTML rendering for bulk RAG, docs, and Jupyter workloads.
- **Linear-time O(n) & 2026 CVE hardened**: bounded nesting depth (`MAX_NESTING_DEPTH = 128`), linear strikethrough, strict URL scheme filtering (`javascript:`/`vbscript:`/`data:text/html`/`data:image/svg+xml` blocked; only `http`/`https`/`mailto`/`tel`/`ftp`, relative/fragment URLs, and base64 raster `data:image/*` allowed), and default HTML escaping (`escape=True`).

## Benchmarks

Measured on Apple Silicon with `tracemalloc` disabled (`demos/bench_mistune.py`, `mistune 3.4.0` vs `mistune-rs 0.1.0`, `plugins=["table", "strikethrough", "url"]`):

| Workload | `mistune` (ms) | `mistune-rs` (ms) | Speedup |
| --- | ---: | ---: | ---: |
| Single 2 KB doc | 0.738 | 0.018 | **41.5x** |
| Single 50 KB doc | 14.932 | 0.340 | **44.0x** |
| Single 500 KB doc | 153.554 | 3.339 | **46.0x** |
| RAG batch (200 × 4 KB, `render_batch`) | 237.621 | 1.119 | **212.3x** |

## Installation

```bash
pip install mistune-rs
```

## Quick Start

```python
import mistune_rs as mistune

md = mistune.create_markdown(plugins=["table", "strikethrough", "task_lists"])
print(md("# Hello **world**\n\n- [x] Ship ~~slow~~ fast Markdown"))

# Parallel batch rendering (releases Python GIL across all CPU cores)
pages = mistune.render_batch(["# Doc 1", "# Doc 2", "# Doc 3"])
```

## License

MIT
