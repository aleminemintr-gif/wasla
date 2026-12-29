"""The brain contract.

A brain is one file in this directory. It needs three things:

    NAME        str   the id a caller passes as "brain" (e.g. "stub")
    DESCRIPTION str   one plain line, shown by /health and tools/list
    run(task, ctx)    does the work and returns a dict

What run() receives
-------------------
task : str
    The task text for this call, exactly as the calling system sent it.

ctx : dict
    principal        str   who the capability was issued for ("user:amin")
    session_id       str   the conversation this call belongs to
    history          list  [{"role": "user"|"assistant", "content": str}, ...]
                           every earlier turn of this conversation
    policy           dict  what the capability allows:
                             tools            list of tool names
                             max_steps        int
                             max_seconds      int
                             max_output_chars int
    answers          dict  values the caller supplied on a retry after the
                           brain asked for input (may be empty)
    deadline         float time.monotonic-style epoch deadline; stop before it
    call_tool(name, args) -> dict
                           the ONLY way a brain reaches an effect. The gateway
                           checks the policy first and returns
                           {"error": "capability_denied", ...} when the tool is
                           not in the capability. A brain must not assume a
                           tool succeeded; it must read the answer.

What run() returns
------------------
    {
      "status": "ok" | "error" | "timeout",
      "output": str,          # the answer handed back to the caller
      "steps":  list,         # optional trace: [{"tool": name, "result": {...}}]
    }

What run() may raise
--------------------
    NeedsInput(question, field)
        when the task cannot proceed without something from the caller. The
        gateway turns this into an MCP `input_required` result carrying an
        elicitation request plus a signed requestState; the caller retries the
        same call with inputResponses, and the brain runs again with those
        values in ctx["answers"].

What a brain must NOT do
------------------------
    Touch the file system, the network, a shell, or a model key on its own
    authority. Anything a brain does outside call_tool() is outside the
    capability the caller handed over, and the gateway cannot bound it.
    That is the whole point of putting the effect behind the gateway.
"""


class NeedsInput(Exception):
    """Raised by a brain that needs a parameter from the caller mid-task."""

    def __init__(self, question: str, field: str = "input"):
        self.question = question
        self.field = field
        super().__init__(question)
