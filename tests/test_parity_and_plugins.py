"""Differential parity, plugin, AST, batch, and monkeypatch tests against mistune 3.x."""

from __future__ import annotations

import threading

import mistune as py_mistune
import mistune_rs
import pytest


def _norm_ws(html: str) -> str:
    return "".join(line.strip() for line in html.strip().splitlines())


class TestBasicParity:
    @pytest.mark.parametrize(
        "md",
        [
            "# Hello World\n",
            "## Subheading\n\nParagraph with **bold** and *italic* and `code`.\n",
            "- one\n- two\n- three\n",
            "1. first\n2. second\n",
            "> A blockquote\n",
            "```python\ndef add(a, b):\n    return a + b\n```\n",
            "[link](https://example.com \"Title\")\n",
            "![alt text](https://example.com/a.png \"Img\")\n",
            "---\n",
            "Line 1  \nLine 2\n",
        ],
    )
    def test_commonmark_matches_mistune_structure(self, md: str) -> None:
        rs_out = mistune_rs.html(md)
        py_out = py_mistune.html(md)
        assert isinstance(rs_out, str)
        assert isinstance(py_out, str)
        # Verify core HTML tags match between mistune 3 and mistune-rs
        for tag in ("<h1>", "<h2>", "<strong>", "<em>", "<code>", "<ul>", "<ol>", "<blockquote>", "<pre>", "<a ", "<img ", "<hr", "<br"):
            if tag in py_out:
                assert tag in rs_out, f"Missing {tag} in mistune_rs output:\nPY: {py_out}\nRS: {rs_out}"

    def test_escape_true_by_default(self) -> None:
        md = "Hello <b>world</b> <script>alert(1)</script>"
        out = mistune_rs.html(md)
        assert "<script>" not in out
        assert "&lt;script&gt;" in out
        assert "<b>" not in out

    def test_escape_false_allows_raw_html(self) -> None:
        md_engine = mistune_rs.create_markdown(escape=False)
        out = md_engine("Hello <span class=\"ok\">world</span>")
        assert '<span class="ok">world</span>' in out

    def test_hard_wrap(self) -> None:
        md_engine = mistune_rs.create_markdown(hard_wrap=True)
        out = md_engine("line one\nline two")
        assert "<br" in out

    def test_empty_and_none_like_inputs(self) -> None:
        assert mistune_rs.html("") == ""
        assert mistune_rs.markdown("") == ""


class TestPlugins:
    def test_table_plugin(self) -> None:
        md = mistune_rs.create_markdown(plugins=["table"])
        out = md("| A | B |\n|---|---|\n| 1 | 2 |\n")
        assert "<table>" in out
        assert "<thead>" in out
        assert "<th>A</th>" in out
        assert "<td>1</td>" in out

    def test_strikethrough_plugin(self) -> None:
        md = mistune_rs.create_markdown(plugins=["strikethrough"])
        out = md("~~deleted~~")
        assert "<del>deleted</del>" in out

    def test_task_lists_plugin(self) -> None:
        md = mistune_rs.create_markdown(plugins=["task_lists"])
        out = md("- [x] done\n- [ ] todo\n")
        assert 'type="checkbox"' in out
        assert "checked" in out

    def test_footnotes_plugin(self) -> None:
        md = mistune_rs.create_markdown(plugins=["footnotes"])
        out = md("Here is a note[^1].\n\n[^1]: Footnote text.\n")
        assert "footnote" in out.lower() or "sup" in out.lower()
        assert "Footnote text." in out

    def test_def_list_plugin(self) -> None:
        md = mistune_rs.create_markdown(plugins=["def_list"])
        out = md("Term\n: Definition\n")
        assert "<dl>" in out
        assert "<dt>Term</dt>" in out
        assert "<dd>Definition</dd>" in out

    def test_url_autolink_plugin(self) -> None:
        md = mistune_rs.create_markdown(plugins=["url"])
        out = md("Visit https://example.com/path?a=1&b=2 today.")
        assert '<a href="https://example.com/path?a=1&amp;b=2">' in out

    def test_abbr_plugin(self) -> None:
        md = mistune_rs.create_markdown(plugins=["abbr"])
        out = md("*[HTML]: Hyper Text Markup Language\n\nHTML is great.\n")
        assert '<abbr title="Hyper Text Markup Language">HTML</abbr>' in out

    def test_mark_insert_spoiler_plugins(self) -> None:
        md = mistune_rs.create_markdown(plugins=["mark", "insert", "spoiler"])
        out = md("==hi== ^^new^^ >!secret!<")
        assert "<mark>hi</mark>" in out
        assert "<ins>new</ins>" in out
        assert '<span class="spoiler">secret</span>' in out

    def test_superscript_subscript_plugins(self) -> None:
        md = mistune_rs.create_markdown(plugins=["superscript", "subscript"])
        out = md("x^2^ and H~2~O")
        assert "<sup>2</sup>" in out
        assert "<sub>2</sub>" in out

    def test_math_plugin(self) -> None:
        md = mistune_rs.create_markdown(plugins=["math"])
        out = md("Inline $a^2 + b^2$ and block:\n\n$$\nE = mc^2\n$$\n")
        assert "a^2 + b^2" in out
        assert "E = mc^2" in out

    def test_formatting_and_speedup_aliases(self) -> None:
        md = mistune_rs.create_markdown(plugins=["formatting", "speedup"])
        out = md("~~del~~ ==mark== ^^ins^^")
        assert "<del>del</del>" in out
        assert "<mark>mark</mark>" in out
        assert "<ins>ins</ins>" in out

    def test_unknown_plugin_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="Unknown plugin"):
            mistune_rs.create_markdown(plugins=["nonexistent_plugin_xyz"])


class TestAstRenderer:
    def test_ast_mode_returns_list_of_tokens(self) -> None:
        md = mistune_rs.create_markdown(renderer="ast", plugins=["strikethrough", "table"])
        tokens = md("# Title\n\nHello **world** ~~old~~\n")
        assert isinstance(tokens, list)
        assert any(t["type"] == "heading" and t["attrs"]["level"] == 1 for t in tokens)
        assert any(t["type"] == "paragraph" for t in tokens)

    def test_ast_none_renderer_alias(self) -> None:
        md = mistune_rs.create_markdown(renderer=None)
        tokens = md("Simple paragraph")
        assert isinstance(tokens, list)
        assert tokens[0]["type"] == "paragraph"


class TestBatchAndThreading:
    def test_render_batch_matches_single(self) -> None:
        docs = [f"# Doc {i}\n\nBody with **bold {i}** and `code {i}`.\n" for i in range(50)]
        batch = mistune_rs.render_batch(docs)
        single = [mistune_rs.html(d) for d in docs]
        assert batch == single

    def test_instance_render_batch_with_plugins(self) -> None:
        md = mistune_rs.create_markdown(plugins=["table", "strikethrough"])
        docs = ["~~a~~", "| x |\n|---|\n| 1 |"]
        assert md.render_batch(docs) == [md(d) for d in docs]

    def test_multithreaded_gil_release(self) -> None:
        md = mistune_rs.create_markdown(plugins=["table", "strikethrough", "url"])
        results: list[str] = []
        errors: list[Exception] = []

        def worker(idx: int) -> None:
            try:
                out = md(f"## Worker {idx}\n\nVisit https://example.com/{idx} ~~old~~")
                results.append(out)
            except Exception as exc:  # noqa: BLE001  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors
        assert len(results) == 8


class TestHelpersAndPatch:
    def test_escape_and_escape_url(self) -> None:
        assert mistune_rs.escape('<a href="x">&') == "&lt;a href=&quot;x&quot;&gt;&amp;"
        assert mistune_rs.escape_url("https://example.com/a b?c=1&d=2") == "https://example.com/a%20b?c=1&d=2"

    def test_patch_and_unpatch_mistune(self) -> None:
        orig_html = py_mistune.html
        try:
            assert not mistune_rs.is_patched()
            mistune_rs.patch()
            assert mistune_rs.is_patched()
            assert py_mistune.html("**patched**") == "<p><strong>patched</strong></p>\n"
            md = py_mistune.create_markdown(plugins=["strikethrough"])
            assert "<del>x</del>" in md("~~x~~")
        finally:
            mistune_rs.unpatch()
            assert not mistune_rs.is_patched()
            assert py_mistune.html is orig_html
