"""Explicit regression tests for all 2026 mistune CVEs (DoS, ReDoS, XSS, URL smuggling)."""

from __future__ import annotations

import time

import mistune_rs
import pytest


class TestCVE2026Mitigations:
    def test_cve_2026_97698_97699_76098_deep_blockquote_and_list_nesting(self) -> None:
        """Deep nesting (5,000+ levels) must not RecursionError or stack overflow."""
        deep_quotes = "> " * 5000 + "leaf"
        t0 = time.perf_counter()
        out = mistune_rs.html(deep_quotes)
        elapsed = time.perf_counter() - t0
        assert "leaf" in out
        assert elapsed < 0.5

        deep_lists = "".join("  " * i + "- item\n" for i in range(500))
        t0 = time.perf_counter()
        out2 = mistune_rs.html(deep_lists)
        elapsed2 = time.perf_counter() - t0
        assert "item" in out2
        assert elapsed2 < 0.5

        # AST mode must also stay safe on deep nesting
        ast_md = mistune_rs.create_markdown(renderer="ast")
        tokens = ast_md(deep_quotes)
        assert isinstance(tokens, list)

    def test_cve_2026_59922_linear_strikethrough_no_quadratic_redos(self) -> None:
        """Repeated ~~x~~ patterns must run in O(n) time, never quadratic ReDoS."""
        md = mistune_rs.create_markdown(plugins=["strikethrough"])
        payload = "~~a~~ " * 10_000 + "~~unclosed"
        t0 = time.perf_counter()
        out = md(payload)
        elapsed = time.perf_counter() - t0
        assert "<del>a</del>" in out
        assert elapsed < 0.5, f"Too slow ({elapsed:.3f}s) — possible quadratic blowup"

    @pytest.mark.parametrize(
        "malicious_md",
        [
            "[click](javascript:alert(1))",
            "[click](JaVaScRiPt:alert(1))",
            "[click](  \t\njavascript:alert(1))",
            "[click](java\tscript:alert(1))",
            "[click](vbscript:msgbox(1))",
            "[click](data:text/html,<script>alert(1)</script>)",
            "![img](javascript:alert(1))",
            "[click](&#106;avascript:alert(1))",
        ],
    )
    def test_cve_2026_59929_blocks_unsafe_url_schemes(self, malicious_md: str) -> None:
        """Unsafe URL schemes in links and images must be neutralized."""
        out = mistune_rs.html(malicious_md)
        low = out.lower()
        assert "javascript:" not in low
        assert "vbscript:" not in low
        assert "data:text/html" not in low

    def test_cve_2026_59929_allows_safe_urls(self) -> None:
        """Safe http/https/mailto/relative/fragment URLs remain intact; data:image/* only in <img>."""
        for url in (
            "https://example.com/path?a=1",
            "http://example.com",
            "mailto:user@example.com",
            "/relative/path",
            "#section-1",
        ):
            out = mistune_rs.html(f"[ok]({url})")
            assert 'href="' in out
            assert 'href=""' not in out

        # Base64 raster data:image/* is allowed in <img> src, blocked in <a href>
        img_out = mistune_rs.html("![ok](data:image/png;base64,AAAA)")
        assert 'src="data:image/png;base64,AAAA"' in img_out
        link_out = mistune_rs.html("[no](data:image/png;base64,AAAA)")
        assert 'href=""' in link_out
        svg_out = mistune_rs.html("![no](data:image/svg+xml;base64,PHN2Zz4=)")
        assert 'src=""' in svg_out

    @pytest.mark.parametrize(
        "xss_payload",
        [
            "<script>alert(1)</script>",
            "<img src=x onerror=alert(1)>",
            "<svg/onload=alert(1)>",
            '![alt](https://example.com/a.png" onerror="alert(1))',
            '[link](https://example.com" onclick="alert(1))',
            "```html\" onmouseover=\"alert(1)\ncode\n```",
        ],
    )
    def test_cve_2026_59926_blocks_xss_under_default_escape(self, xss_payload: str) -> None:
        """Raw HTML and attribute injection must be escaped under default escape=True."""
        out = mistune_rs.html(xss_payload)
        assert "<script>" not in out
        assert "onerror=" not in out or "&quot;" in out or "&lt;" in out
        assert "<svg" not in out
        assert 'onclick="alert' not in out
        assert 'onmouseover="alert' not in out
