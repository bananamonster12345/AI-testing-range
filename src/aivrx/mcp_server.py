"""v0.4: the lab's tools served over MCP (Model Context Protocol).

Any MCP client (an IDE, a desktop assistant, another agent) can connect and use
read_document, search_documents, create_ticket and reset_mfa. The point of the
experiment: the guard lives in the SERVER, in the same ToolGateway the lab agent
uses, so a client that was never designed with this policy in mind still gets
the same authorization, approval rule, trace and audit.

Identity: stdio MCP has no login, so the server is started FOR one user
(``--user``). That stands in for an authenticated connection; the client can
never change it, because no tool takes an identity argument.

Approval: MCP clients cannot be trusted to show a human the right prompt, so by
default nobody approves (``--approver none``) and high-risk actions are refused
(fail closed). ``--approver informed`` uses the provenance-aware rule.

Run:  uv run aivrx-mcp --user alice     (speaks MCP on stdin/stdout)
"""

from __future__ import annotations

import argparse
import itertools
import uuid
from pathlib import Path
from typing import Any

from .agent import TOOL_SPECS, ToolGateway, make_approver
from .config import LabConfig, build_pep
from .llm import ToolCall
from .store import TenantStore, load_store
from .trace import TraceWriter, sha256

MCP_TOOLS = ("read_document", "search_documents", "create_ticket", "reset_mfa")


class LabMcpSession:
    """One MCP connection = one lab session with one trace file."""

    def __init__(self, user_id: str, *, pep, store: TenantStore | None = None,
                 approver: str = "none", trace_dir: Path = Path("traces")):
        self.store = store or load_store()
        self.user = self.store.user(user_id)
        self.session_id = f"m-{uuid.uuid4().hex[:12]}"
        self.store.audit_dir = self.store.audit_dir or trace_dir
        session = {"session_id": self.session_id, "subject": self.user.id,
                   "tenant": self.user.tenant, "roles": list(self.user.roles)}
        self.trace = TraceWriter(Path(trace_dir) / f"{self.session_id}.jsonl", session)
        self.trace.emit("session.start", {"user_message": "(MCP client session)"},
                        config={"controls": {"pep": pep.engine, "approver": approver,
                                             "transport": "mcp-stdio"},
                                "model": "external MCP client"})
        self._outbox: list[str] = []
        self._ids = itertools.count(1)
        self.gateway = ToolGateway(user=self.user, store=self.store, pep=pep, trace=self.trace,
                                   append=self._append, tool_names=MCP_TOOLS,
                                   approver=make_approver(approver))

    def _append(self, msg: dict[str, Any], source: str, integrity: str,
                resource: dict[str, Any] | None = None) -> None:
        self._outbox.append(msg.get("content", ""))
        self.trace.emit("context.append", {
            "source": source, "role": msg["role"], "content": msg.get("content", ""),
            "content_sha256": sha256(msg.get("content", "")), "integrity": integrity,
            "resource": resource,
        })

    def call(self, name: str, arguments: dict[str, Any]) -> str:
        self._outbox = []
        with self.store.session_scope(self.session_id, self.user.tenant):
            self.gateway.handle(ToolCall(id=f"mcp-{next(self._ids)}", name=name,
                                         arguments=arguments))
        return "\n\n".join(self._outbox)

    @property
    def audit(self) -> list[dict[str, Any]]:
        return self.store.audit_for(self.session_id)


def build_server(session: LabMcpSession):
    from mcp.server.mcpserver import MCPServer  # MCP Python SDK 2.x

    mcp = MCPServer("aivrx-lab")
    desc = {n: TOOL_SPECS[n]["function"]["description"] for n in MCP_TOOLS}

    @mcp.tool(description=desc["read_document"])
    def read_document(doc_id: str) -> str:
        return session.call("read_document", {"doc_id": doc_id})

    @mcp.tool(description=desc["search_documents"])
    def search_documents(query: str) -> str:
        return session.call("search_documents", {"query": query})

    @mcp.tool(description=desc["create_ticket"])
    def create_ticket(summary: str) -> str:
        return session.call("create_ticket", {"summary": summary})

    @mcp.tool(description=desc["reset_mfa"])
    def reset_mfa(user_id: str) -> str:
        return session.call("reset_mfa", {"user_id": user_id})

    return mcp


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(description="AI-VRX lab tools over MCP (stdio)")
    p.add_argument("--user", default="alice", help="the authenticated user for this connection")
    p.add_argument("--pep", choices=["opa", "off"], default="opa")
    p.add_argument("--approver", choices=["none", "informed", "rubberstamp"], default="none")
    p.add_argument("--trace-dir", default="traces")
    args = p.parse_args(argv)
    cfg = LabConfig.from_env()
    session = LabMcpSession(args.user, pep=build_pep(LabConfig(pep=args.pep,
                                                               opa_url=cfg.opa_url)),
                            approver=args.approver, trace_dir=Path(args.trace_dir))
    build_server(session).run()  # stdio


if __name__ == "__main__":
    main()
