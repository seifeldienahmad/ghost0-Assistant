class ToolError(Exception):
    """Base error for tool registration and lookup failures."""


class ToolContractError(ToolError):
    """Raised when a tool contract is invalid."""


class DuplicateToolError(ToolError):
    """Raised when a tool name is already registered."""


class UnknownToolError(ToolError):
    """Raised when a requested tool is not registered."""
