# Controlled Tool Execution Foundation

Ghost0 remains a single-process modular monolith. The conversational Pipeline
collects evidence, builds a prompt through `PromptLoader`, and calls the
provider. The tool execution package is intentionally separate from that
Pipeline and does not participate in LLM tool selection. `Session.request_tool`
accepts a typed request from a trusted host integration, validates it through
`ToolRegistry`, evaluates its declared scope, and either executes an already
authorized operation or returns an `APPROVAL_REQUIRED` result containing a
structured `ApprovalRequest`.

The current CLI does not collect structured approval input. A future host/UI
integration must display the approval request to a human and call
`Session.resolve_tool_approval` with the approval ID and the human's explicit
decision. Approval previews are deeply immutable. Approval IDs are one-use and
tied to the exact tool, action, parameters, session, and declared scope. The
model-facing request contains no approval field, and approval resolution must
not be exposed as a tool.

Target-scoped tools require an exact `EngagementScope` target match. Missing
or ambiguous scope returns `CLARIFICATION_REQUIRED`; an out-of-scope target
returns `INVALID`. Scope matching does not expand hostnames, wildcards, or
ranges. The caller supplies any pre-authorized operation grants through
`ExecutionContext`; grants bind to a single operation fingerprint and scope.

The audit log is in-memory and separate from conversation history and evidence.
Tool output is schema-validated, normalized, and redacted according to the
tool contract before it appears in the execution record. It is not appended to
the conversation or promoted to trusted instructions. JSON arguments and
outputs deeper than 64 nested containers are rejected.

No live tools are registered by default. Tool handlers must be implemented by
trusted application code and should be asynchronous so execution timeouts can
cancel their work. The current CLI does not invoke tool execution, and this
foundation does not add a decision loop, shell runner, network scanner, or
exploit capability.
