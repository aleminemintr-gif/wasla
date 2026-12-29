"""The reference brain.

Deterministic, not intelligent. It exists so the transport, the conversation
handle, the capability token and the gateway's enforcement can be exercised
end to end before a real model is plugged in.

Behaviour is driven by markers in the task text, so a test can ask for a
specific path without guessing what a model would do:

    SAVE <text>   write a note through the gateway's notes.write tool
    DENY <text>   try a tool the capability does not grant (shell.exec)
    ASK <text>    ask the caller for a missing parameter (MCP input_required)
    anything else answer with the turn number of this conversation
"""

from contract import NeedsInput

NAME = "stub"
DESCRIPTION = "deterministic placeholder brain: proves the pipe, does not think"


def run(task, ctx):
    steps = []
    up = task.upper()
    answers = ctx.get("answers") or {}

    # a retry after the caller answered our question
    if answers and "note_name" in answers:
        name = str(answers["note_name"]).strip() or "note"
        res = ctx["call_tool"]("notes.write", {"name": name, "text": task})
        steps.append({"tool": "notes.write", "result": res})
        if res.get("error"):
            return {"status": "error", "steps": steps,
                    "output": f"could not write the note: {res.get('error')}"}
        return {"status": "ok", "steps": steps,
                "output": f"wrote {res.get('saved')} ({res.get('bytes')} bytes) after you supplied the name"}

    if "ASK" in up:
        raise NeedsInput("What name should the note be saved under?", "note_name")

    if "DENY" in up:
        res = ctx["call_tool"]("shell.exec", {"cmd": "id"})
        steps.append({"tool": "shell.exec", "result": res})
        return {"status": "ok", "steps": steps,
                "output": f"the gateway refused the tool: {res.get('error')}"}

    if "SAVE" in up:
        name = "note-" + str(abs(hash(task)) % 100000)
        res = ctx["call_tool"]("notes.write", {"name": name, "text": task})
        steps.append({"tool": "notes.write", "result": res})
        if res.get("error"):
            return {"status": "error", "steps": steps,
                    "output": f"could not write: {res.get('error')}"}
        clock = ctx["call_tool"]("time.now", {})
        steps.append({"tool": "time.now", "result": clock})
        return {"status": "ok", "steps": steps,
                "output": f"saved as {res.get('saved')} at {clock.get('now')}"}

    turns = len(ctx.get("history") or []) // 2 + 1
    return {"status": "ok", "steps": steps,
            "output": f"turn {turns} of this conversation. you said: {task[:400]}"}
