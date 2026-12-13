"""Regression tests for every P0, P1, and P2 finding from the blind security & parity audit."""

from __future__ import annotations

import time

import mistune as py_mistune
import mistune_rs
import pytest


class TestP0AuditRegressions:
    def test_p0_1_code_block_not_corrupted_by_inline_plugins(self) -> None:
        md = mistune_rs.create_markdown(
            plugins=["mark", "insert", "spoiler", "url", "abbr", "superscript", "subscript"]
        )
        src = (
            "*[HTML]: HyperText Markup Language\n\n"
            "```python\n"
            "if a == b and c == d:\n"
            '    url = "https://example.com"\n'
            "    x = HTML\n"
            "    y = a^2^ + H~2~O\n"
            "    z = >!not_a_spoiler!<\n"
            "```\n"
        )
        out = md(src)
        assert "<pre><code class=\"language-python\">" in out
        assert "<mark>" not in out
        assert "<a href=" not in out
        assert "<abbr" not in out
        assert "<sup>" not in out
        assert "<sub>" not in out
        assert 'class="spoiler"' not in out

    def test_p0_2_image_alt_does_not_leak_inline_tags_or_html(self) -> None:
        out1 = mistune_rs.html("![hello *world* `code`](https://example.com/a.png)")
        assert out1 == '<p><img src="https://example.com/a.png" alt="hello world code" /></p>\n'

        out2 = mistune_rs.html("![hello <script>x</script>](https://example.com/a.png)")
        assert out2 == '<p><img src="https://example.com/a.png" alt="hello x" /></p>\n'

        md_raw = mistune_rs.create_markdown(escape=False)
        out3 = md_raw("![hello <script>x</script>](https://example.com/a.png)")
        assert "<script>" not in out3
        assert '<img src="https://example.com/a.png" alt="hello x" />' in out3

    def test_p0_3_escape_url_encodes_single_quotes(self) -> None:
        escaped = mistune_rs.escape_url("https://example.com/'onclick='alert(1)")
        assert "'" not in escaped
        assert "%27" in escaped

    def test_p0_4_ast_stack_not_corrupted_beyond_max_nesting_depth(self) -> None:
        ast_md = mistune_rs.create_markdown(renderer="ast")
        tokens = ast_md("- outer\n  " + "- " * 70 + "leaf\n- sibling\n")
        assert [t["type"] for t in tokens] == ["list"]

        tokens2 = ast_md("> " + "- " * 70 + "leaf\n>\n> second")
        assert [t["type"] for t in tokens2] == ["block_quote"]

    def test_p0_5_markdown_helper_accepts_mistune_kwargs_and_works_when_patched(self) -> None:
        assert "<b>raw</b>" in mistune_rs.markdown("<b>raw</b>", escape=False)
        assert "<del>x</del>" in mistune_rs.markdown("~~x~~", plugins=["strikethrough"])
        ast = mistune_rs.markdown("# Hi", renderer="ast")
        assert isinstance(ast, list) and ast[0]["type"] == "heading"

        try:
            mistune_rs.patch()
            assert "<del>ok</del>" in py_mistune.markdown("~~ok~~", plugins=["strikethrough"])
        finally:
            mistune_rs.unpatch()


class TestP1AuditRegressions:
    def test_p1_1_abbr_ignores_fenced_code_blocks_and_matches_longest_deterministically(self) -> None:
        md = mistune_rs.create_markdown(plugins=["abbr"])
        src = (
            "*[HTML]: HyperText\n"
            "*[HTML5]: HyperText 5\n\n"
            "```markdown\n"
            "*[FAKE]: Should Not Be Stripped\n"
            "```\n\n"
            "HTML5 and HTML and FAKE.\n"
        )
        out = md(src)
        assert "*[FAKE]: Should Not Be Stripped" in out
        assert '<abbr title="HyperText 5">HTML5</abbr>' in out
        assert '<abbr title="HyperText">HTML</abbr>' in out
        assert 'title="Should Not Be Stripped"' not in out

    def test_p1_1_abbr_linear_scaling_under_many_definitions(self) -> None:
        defs = "\n".join(f"*[TERM{i}]: Definition {i}" for i in range(500))
        body = "word " * 5000 + "TERM42"
        md = mistune_rs.create_markdown(plugins=["abbr"])
        t0 = time.perf_counter()
        out = md(defs + "\n\n" + body)
        elapsed = time.perf_counter() - t0
        assert '<abbr title="Definition 42">TERM42</abbr>' in out
        assert elapsed < 0.25

    def test_p1_2_ast_handles_math_footnotes_task_lists_def_lists_and_inline_html(self) -> None:
        md = mistune_rs.create_markdown(
            renderer="ast",
            escape=False,
            plugins=["math", "footnotes", "task_lists", "def_list"],
        )
        tokens = md(
            "Inline $x+1$ and note[^1] and <span>hi</span>.\n\n"
            "- [x] done\n\n"
            "Term\n: Def\n\n"
            "[^1]: Footnote body\n"
        )
        flat_types: list[str] = []

        def walk(nodes: list[dict]) -> None:
            for n in nodes:
                flat_types.append(n["type"])
                if "children" in n:
                    walk(n["children"])

        walk(tokens)
        assert "inline_math" in flat_types
        assert "footnote_ref" in flat_types
        assert "inline_html" in flat_types
        assert "task_list_item" in flat_types
        assert "def_list" in flat_types
        assert "footnote_item" in flat_types

    def test_p1_3_escape_href_percent_encodes_control_chars(self) -> None:
        out = mistune_rs.html("[x](https://example.com/a&#x0a;b)")
        assert "\n" not in out.split('href="', 1)[1].split('"', 1)[0]
        assert "%0A" in out

    def test_p1_4_spoiler_at_start_of_line(self) -> None:
        md = mistune_rs.create_markdown(plugins=["spoiler"])
        out = md(">!secret!<")
        assert '<span class="spoiler">secret</span>' in out
        assert "<blockquote>" not in out

    def test_p1_5_double_delimiters_do_not_leak_into_single_sup_or_sub(self) -> None:
        md = mistune_rs.create_markdown(plugins=["strikethrough", "subscript", "insert", "superscript"])
        out1 = md("~~foo~bar~")
        assert "<sub>foo</sub>" not in out1
        out2 = md("^^foo^bar^")
        assert "<sup>foo</sup>" not in out2


class TestP2AuditRegressions:
    def test_p2_url_autolink_preserves_balanced_parentheses(self) -> None:
        md = mistune_rs.create_markdown(plugins=["url"])
        out = md("See https://en.wikipedia.org/wiki/Rust_(programming_language).")
        assert 'href="https://en.wikipedia.org/wiki/Rust_(programming_language)"' in out

    def test_p2_bare_string_plugins_raises_type_error(self) -> None:
        with pytest.raises(TypeError, match="iterable"):
            mistune_rs.create_markdown(plugins="table")
