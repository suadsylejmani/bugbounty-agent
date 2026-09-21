"""bugbounty-agent: a local, scope-enforced harness for authorized research.

Design rule that everything else follows from: **agents never touch the
network.** All traffic goes through
:class:`~bugbounty_agent.tools.http_client.ControlledHTTPClient`, which runs
scope -> policy -> rate limit -> request -> audit for every call.
"""

from .core.config import AppConfig
from .core.program import Program, ProgramRegistry
from .core.scope import ScopeDecision, ScopeEngine
from .runtime import Session

__version__ = "0.1.0"

__all__ = [
    "AppConfig",
    "Program",
    "ProgramRegistry",
    "ScopeDecision",
    "ScopeEngine",
    "Session",
    "__version__",
]
