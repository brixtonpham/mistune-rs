"""Fast, O(n), DoS/XSS-hardened Rust drop-in replacement for ``mistune`` v3."""

from __future__ import annotations

import html as _html
import threading
from collections.abc import Iterable
from typing import Any, Literal
from urllib.parse import quote as _url_quote

from mistune_rs import _core

__version__ = "0.1.0"

PLUGINS: tuple[str, ...] = (
    "table",
    "strikethrough",
    "footnotes",
    "task_lists",
    "url",
    "def_list",
    "abbr",
    "mark",
    "insert",
    "superscript",
    "subscript",
    "math",
    "spoiler",
    "formatting",
    "speedup",
)


def _normalize_plugins(plugins: Iterable[Any] | None) -> list[str] | None:
    if plugins is None:
        return None
    if isinstance(plugins, (str, bytes)):
        raise TypeError("plugins must be an iterable of plugin names, not a bare str/bytes")
    out: list[str] = []
    for p in plugins:
        if isinstance(p, str):
            out.append(p)
        elif callable(p) and hasattr(p, "__name__") and p.__name__ in PLUGINS:
            out.append(p.__name__)
        else:
            raise ValueError(f"Unsupported plugin: {p!r}")
    return out


class Markdown:
    """Callable Markdown renderer matching ``mistune.Markdown``."""

    def __init__(
        self,
        renderer: Literal["html", "ast"] | None = "html",
        *,
        escape: bool = True,
        hard_wrap: bool = False,
        plugins: Iterable[Any] | None = None,
    ) -> None:
        if renderer not in ("html", "ast", None):
            raise ValueError(f"Unsupported renderer: {renderer!r} (expected 'html' or 'ast')")
        self.escape = bool(escape)
        self.hard_wrap = bool(hard_wrap)
        self.renderer = "ast" if renderer is None else renderer
        self.plugins = _normalize_plugins(plugins)
        self._engine = _core.MarkdownEngine(
            escape=self.escape,
            hard_wrap=self.hard_wrap,
            plugins=self.plugins,
        )

    def parse(self, s: str) -> Any:
        if not isinstance(s, str):
            raise TypeError(f"Expected str, got {type(s).__name__}")
        if self.renderer == "ast":
            return self._engine.render_ast(s)
        return self._engine.render_html(s)

    def __call__(self, s: str) -> Any:
        return self.parse(s)

    def render_batch(self, texts: list[str]) -> list[Any]:
        """Render a list of Markdown strings in parallel (HTML mode releases the GIL)."""
        if self.renderer != "html":
            return [self._engine.render_ast(t) for t in texts]
        return self._engine.render_batch(texts)


_DEFAULT_MD = Markdown(escape=True, hard_wrap=False, renderer="html")


def create_markdown(
    escape: bool | None = None,
    hard_wrap: bool = False,
    renderer: Literal["html", "ast"] | None = "html",
    plugins: Iterable[Any] | None = None,
) -> Markdown:
    """Create a configured ``Markdown`` renderer (drop-in for ``mistune.create_markdown``)."""
    eff_escape = True if escape is None else bool(escape)
    return Markdown(
        escape=eff_escape,
        hard_wrap=hard_wrap,
        renderer=renderer,
        plugins=plugins,
    )


def html(text: str) -> str:
    """Render Markdown text to HTML using default safe settings (``escape=True``)."""
    return _DEFAULT_MD(text)


def markdown(
    text: str,
    escape: bool = True,
    renderer: Literal["html", "ast"] | None = "html",
    plugins: Iterable[Any] | None = None,
) -> Any:
    """Render Markdown text matching ``mistune.markdown(text, escape=True, renderer='html', plugins=None)``."""
    if escape and renderer == "html" and plugins is None:
        return _DEFAULT_MD(text)
    md = create_markdown(escape=escape, renderer=renderer, plugins=plugins)
    return md(text)


def render_batch(
    texts: list[str],
    *,
    escape: bool = True,
    hard_wrap: bool = False,
    plugins: Iterable[Any] | None = None,
) -> list[str]:
    """Parallel GIL-released Rayon batch HTML rendering for bulk Markdown workloads."""
    norm_plugins = _normalize_plugins(plugins)
    return _core.render_batch(
        texts,
        escape=escape,
        hard_wrap=hard_wrap,
        plugins=norm_plugins,
    )


def escape(s: str, quote: bool = True) -> str:
    """Escape HTML special characters."""
    return _html.escape(s, quote=quote)


def escape_url(link: str) -> str:
    """Percent-encode a URL safely for HTML attributes (encodes single quotes as ``%27``)."""
    return _url_quote(link, safe=":/?#[]@!$&()*+,;=-._~%")


_PATCH_LOCK = threading.Lock()
_PATCH_ORIGINALS: dict[str, Any] = {}
_PATCHED = False


def patch() -> None:
    """Replace upstream ``mistune`` entry points with ``mistune_rs`` equivalents."""
    global _PATCHED
    with _PATCH_LOCK:
        if _PATCHED:
            return
        import mistune as _upstream  # type: ignore[import-not-found]

        for name in ("html", "markdown", "create_markdown"):
            if hasattr(_upstream, name):
                _PATCH_ORIGINALS[name] = getattr(_upstream, name)
            setattr(_upstream, name, globals()[name])
        _PATCHED = True


def unpatch() -> None:
    """Restore upstream ``mistune`` entry points previously replaced by ``patch()``."""
    global _PATCHED
    with _PATCH_LOCK:
        if not _PATCHED:
            return
        import mistune as _upstream  # type: ignore[import-not-found]

        for name, orig in _PATCH_ORIGINALS.items():
            setattr(_upstream, name, orig)
        _PATCH_ORIGINALS.clear()
        _PATCHED = False


def is_patched() -> bool:
    """Return True if upstream ``mistune`` is currently patched."""
    with _PATCH_LOCK:
        return _PATCHED


__all__ = [
    "PLUGINS",
    "Markdown",
    "__version__",
    "create_markdown",
    "escape",
    "escape_url",
    "html",
    "is_patched",
    "markdown",
    "patch",
    "render_batch",
    "unpatch",
]
