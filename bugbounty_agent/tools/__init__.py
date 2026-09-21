"""Tools: the capabilities agents are allowed to use.

The controlled HTTP client lives here and is the single network egress point
for the whole framework.
"""

from .http_client import ControlledHTTPClient, HttpResult, redact
from .registry import Tool, ToolRegistry

__all__ = ["ControlledHTTPClient", "HttpResult", "Tool", "ToolRegistry", "redact"]
