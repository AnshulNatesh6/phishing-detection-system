"""
Behaviour Analysis Agent Package.
Exports core behaviour analysis, redirect tracing, and network/SSRF protection utilities.
"""

from .behaviour_agent import (
    analyze_behaviour,
    analyze_redirect_chain,
    is_safe_destination_host,
    is_private_or_local_host,
    is_private_ip,
    get_registered_domain,
)

__all__ = [
    "analyze_behaviour",
    "analyze_redirect_chain",
    "is_safe_destination_host",
    "is_private_or_local_host",
    "is_private_ip",
    "get_registered_domain",
]
