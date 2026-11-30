"""
Behaviour Analysis Agent Package.
Exports core behaviour analysis, redirect tracing, and network/SSRF protection utilities.
"""

from typing import Any

__all__ = [
    "analyze_behaviour",
    "analyze_redirect_chain",
    "is_safe_destination_host",
    "is_private_or_local_host",
    "is_private_ip",
    "get_registered_domain",
]


def __getattr__(name: str) -> Any:
    if name in __all__:
        from . import behaviour_agent
        return getattr(behaviour_agent, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(list(globals().keys()) + __all__)
