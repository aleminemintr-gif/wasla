"""Template for a real brain. Copy this file, rename it, and it loads.

Nothing else in the gateway changes: the endpoint, the handle, the capability
token and the enforcement stay exactly as they are. See contract.py for the
full contract.

Typical bodies for run():

  * a local model        call your model, put the answer in "output"
  * a hosted model       same, with the key read from this machine's environment
  * an existing assistant  POST the task to it, return its reply

Whatever the brain needs from the outside world, the rule is the same: read
inputs from task/ctx, return text, and reach every side effect through
ctx["call_tool"] so the caller's capability still bounds it.
"""

from contract import NeedsInput  # noqa: F401  (available if you need to ask)

NAME = "template"           # the id a caller passes as "brain"
DESCRIPTION = "copy me: replace run() with a real model call"


def run(task, ctx):
    # Example: one tool call the caller may or may not have granted.
    # res = ctx["call_tool"]("time.now", {})
    # if res.get("error"):
    #     return {"status": "error", "output": "no clock in this capability", "steps": []}

    return {
        "status": "ok",
        "output": f"template brain received: {task[:200]}",
        "steps": [],
    }
