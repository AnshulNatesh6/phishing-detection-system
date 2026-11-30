"""
Webpage Analysis Agent Package.
Exports Playwright-based rendered webpage analysis, BeautifulSoup HTML analysis,
and SSRF destination checking.
"""

from typing import Any

__all__ = [
    "analyze_rendered_webpage",
    "analyze_webpage",
    "analyze_webpage_playwright",
    "is_safe_destination_host",
]


def __getattr__(name: str) -> Any:
    if name in __all__:
        from . import webpage_agent
        return getattr(webpage_agent, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(list(globals().keys()) + __all__)
