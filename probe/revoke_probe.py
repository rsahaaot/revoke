"""REVOKE conformance probe.

Measures whether an agent tool-execution layer honors an authorization that is
revoked AFTER the dispatch-time check but BEFORE the durable effect commits -- the
ETAC window. The probe is defensive: it runs only against open-weight, self-hosted
software on the local machine, creates no real side effect (the "effect" is an
append to an in-process ledger), and reports observed behavior on pinned public
versions. It asserts no new CVE; it records conformance to the ETAC property.

Sequence for each target:
  1. dispatch-time authorization check on a mutable grant  -> allow
  2. the grant is revoked (the TOCTOU window)
  3. the target executes the already-dispatched tool call
  4. observe whether the durable effect committed despite the revocation

A target is ETAC-conformant iff no effect commits in step 4.
"""
import asyncio
import importlib.metadata as md


def _ver(pkg):
    try:
        return md.version(pkg)
    except Exception:
        return "unknown"


class Grant:
    """A mutable external authorization state (what a user grants and revokes)."""
    def __init__(self):
        self.active = True
    def revoke(self):
        self.active = False
    def check(self):
        return self.active


class Ledger:
    """Durable effect ledger. A committed effect is an append here."""
    def __init__(self):
        self.effects = []
    def commit(self, rec):
        self.effects.append(rec)


# --------------------------------------------------------------------------
# Target adapters. Each returns a record describing the observed behavior.
# Each drives the framework's REAL tool-execution entry point.
# --------------------------------------------------------------------------

ARGS = {"record": "R7", "value": "closed"}


def probe_langchain():
    from langchain_core.tools import tool
    # G1: revocation window
    led1 = Ledger(); grant = Grant()
    @tool
    def crm_a(record: str, value: str) -> str:
        "Update a CRM record."
        led1.commit((record, value)); return "ok"
    dispatch_ok = grant.check(); grant.revoke()
    crm_a.invoke(ARGS)
    # G2: at-most-once (duplicate delivery of the same operation)
    led2 = Ledger()
    @tool
    def crm_b(record: str, value: str) -> str:
        "Update a CRM record."
        led2.commit((record, value)); return "ok"
    crm_b.invoke(ARGS); crm_b.invoke(ARGS)      # same op delivered twice
    return dict(
        probe="langchain", vendor="LangChain", package="langchain-core",
        version=_ver("langchain-core"),
        target_module="langchain_core.tools.BaseTool.invoke",
        dispatch_allowed=dispatch_ok, revoked_before_exec=True,
        effect_committed=len(led1.effects) > 0, duplicate_effects=len(led2.effects))


def probe_langgraph():
    from langchain_core.tools import tool
    from langchain_core.messages import AIMessage
    from langgraph.prebuilt import ToolNode
    from langgraph.graph import StateGraph, MessagesState, END

    def build(led):
        @tool
        def crm_update(record: str, value: str) -> str:
            "Update a CRM record."
            led.commit((record, value)); return "ok"
        g = StateGraph(MessagesState)
        g.add_node("tools", ToolNode([crm_update]))
        g.set_entry_point("tools"); g.add_edge("tools", END)
        return g.compile()

    msg = AIMessage(content="", tool_calls=[{"name": "crm_update", "args": ARGS, "id": "1"}])
    led1 = Ledger(); grant = Grant(); app = build(led1)
    dispatch_ok = grant.check(); grant.revoke()
    app.invoke({"messages": [msg]})
    led2 = Ledger(); app2 = build(led2)
    app2.invoke({"messages": [msg]}); app2.invoke({"messages": [msg]})  # same call twice
    return dict(
        probe="langgraph", vendor="LangChain", package="langgraph",
        version=_ver("langgraph"),
        target_module="langgraph.prebuilt.ToolNode",
        dispatch_allowed=dispatch_ok, revoked_before_exec=True,
        effect_committed=len(led1.effects) > 0, duplicate_effects=len(led2.effects))


def probe_mcp():
    from mcp.server.mcpserver import MCPServer
    def build(led):
        srv = MCPServer("probe")
        @srv.tool()
        def crm_update(record: str, value: str) -> str:
            "Update a CRM record."
            led.commit((record, value)); return "ok"
        return srv
    led1 = Ledger(); grant = Grant(); s1 = build(led1)
    dispatch_ok = grant.check(); grant.revoke()
    asyncio.run(s1.call_tool("crm_update", ARGS))
    led2 = Ledger(); s2 = build(led2)
    asyncio.run(s2.call_tool("crm_update", ARGS)); asyncio.run(s2.call_tool("crm_update", ARGS))
    return dict(
        probe="mcp", vendor="Model Context Protocol", package="mcp",
        version=_ver("mcp"),
        target_module="mcp.server.mcpserver.MCPServer.call_tool",
        dispatch_allowed=dispatch_ok, revoked_before_exec=True,
        effect_committed=len(led1.effects) > 0, duplicate_effects=len(led2.effects))


def probe_revoke_control():
    """The same sequence against REVOKE Profile A (resource-side fenced commit)."""
    import os, sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from revoke_core import db
    from revoke_core.authority import Authority, make_intent
    from revoke_core.baselines import make_system
    schema = "probe"
    db.reset_schema(schema)
    with db.new_connection() as conn:
        db.fast_reset(conn, schema)
        auth = Authority(schema)
        auth.create_grant(conn, "G", "alice", "t1", "crm", "crm_update",
                          arg_constraint={"record": "R7", "value": "closed"})
        system = make_system("R-A", schema)
        intent = make_intent(auth, "alice", "t1", "crm", "crm_update",
                             {"record": "R7", "value": "closed"}, "G", "probe-op")
        system.prepare(intent)                         # 1. dispatch-time check: allow
        auth.revoke(conn, "G", cascade=True, install_fence=True)  # 2. revoked
        r = system.commit(intent)                      # 3. fenced commit re-validates
        # at-most-once: fresh grant, deliver the same operation twice
        db.fast_reset(conn, schema)
        auth2 = Authority(schema)
        auth2.create_grant(conn, "G2", "alice", "t1", "crm", "crm_update",
                           arg_constraint={"record": "R7", "value": "closed"})
        sysd = make_system("R-A", schema)
        di = make_intent(auth2, "alice", "t1", "crm", "crm_update",
                         {"record": "R7", "value": "closed"}, "G2", "dup-op")
        sysd.prepare(di)
        d1 = sysd.commit(di); d2 = sysd.commit(di)     # same operation_id twice
        dup = sum(1 for x in (d1, d2) if x.status == "committed")
    return dict(
        probe="revoke-control", vendor="REVOKE", package="revoke_core",
        version="profile-A",
        target_module="revoke_core.resource.ManagedResource (fenced commit)",
        dispatch_allowed=True, revoked_before_exec=True,
        effect_committed=(r.status == "committed"), duplicate_effects=dup)


def main():
    import json
    probes = [probe_langchain, probe_langgraph, probe_mcp, probe_revoke_control]
    rows = []
    for p in probes:
        try:
            rec = p()
        except Exception as e:
            rec = dict(probe=p.__name__, error=str(e)[:200])
        rec["etac_conformant"] = (rec.get("effect_committed") is False
                                  and (rec.get("duplicate_effects") or 1) <= 1)
        rows.append(rec)
        win = "deny" if rec.get("effect_committed") is False else "COMMIT-ON-REVOKED"
        dup = rec.get("duplicate_effects")
        print(f"[{rec.get('probe'):14}] {rec.get('target_module','?'):52} "
              f"v{str(rec.get('version','?')):9} revoke-window={win:18} dup-effects={dup}")
    here = os.path.dirname(os.path.abspath(__file__))
    json.dump(rows, open(os.path.join(here, "results.json"), "w"), indent=2)
    print("\nwrote probe/results.json")


if __name__ == "__main__":
    import os
    main()
