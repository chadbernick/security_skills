"""Writable RAG corpora, multi-agent handoffs and A2A servers, MCP token passthrough, tools/list_changed refreshes
and sampling handlers. Every case has a safe form next to it. Inputs are written to a temporary directory at run
time."""
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import lah_rules as R  # noqa: E402
import report  # noqa: E402
import scan  # noqa: E402
import surface  # noqa: E402

NEW = {"rag-ingest-untrusted", "agent-handoff-unguarded", "a2a-server-no-auth", "mcp-token-passthrough",
       "mcp-tools-list-changed", "mcp-sampling-unapproved"}


def write(files) -> Path:
    d = Path(tempfile.mkdtemp())
    for k, v in files.items():
        (d / k).parent.mkdir(parents=True, exist_ok=True)
        (d / k).write_text(v)
    return d


def found(files, rule=None):
    fs = scan.check(scan.collect(str(write(files))))
    return [f for f in fs if (f["rule"] == rule if rule else f["rule"] in NEW)]


ROUTE = """from fastapi import FastAPI, Request, Depends
from langchain_core.documents import Document
from langchain_community.vectorstores import Chroma
app = FastAPI()
store = Chroma(persist_directory="/srv/kb")
"""


class RagIngest(unittest.TestCase):
    def test_open_upload_route(self):
        f = found({"app.py": ROUTE + "@app.post('/kb')\nasync def up(request: Request):\n"
                   "    body = await request.json()\n    store.add_texts([body['text']])\n"}, "rag-ingest-untrusted")
        self.assertEqual([(x["line"], x["severity"]) for x in f], [(9, "high")])

    def test_tenant_or_source_tag_is_safe(self):
        for meta in ("metadata={'tenant_id': user.tenant_id}", "metadata={'source': 'customer_upload'}"):
            code = ROUTE + ("@app.post('/kb')\nasync def up(request: Request, user=Depends(me)):\n"
                            "    body = await request.json()\n"
                            f"    store.add_documents([Document(page_content=body['text'], {meta})])\n")
            self.assertEqual(found({"app.py": code}, "rag-ingest-untrusted"), [], meta)

    def test_route_through_a_helper_module(self):
        kb = ("from langchain_community.vectorstores import Chroma\nstore = Chroma()\n"
              "def ingest_text(text):\n    store.add_texts([text])\n")
        app = ("from fastapi import FastAPI\nfrom .kb import ingest_text\nimport openai\napp = FastAPI()\n"
               "@app.post('/kb')\ndef up(text: str):\n    ingest_text(text)\n")
        f = found({"svc/__init__.py": "", "svc/kb.py": kb, "svc/app.py": app}, "rag-ingest-untrusted")
        self.assertEqual([(x["file"], x["line"]) for x in f], [("svc/kb.py", 4)])

    def test_tool_argument_into_chroma_and_a_startup_load(self):
        code = ("from langchain_core.tools import tool\nimport chromadb\ncoll = chromadb.Client().get_collection('kb')\n"
                "@tool\ndef remember(note: str) -> str:\n    'save a note'\n    coll.add(ids=['1'], documents=[note])\n"
                "    return 'ok'\n"
                "def seed():\n    coll.add(ids=['0'], documents=[open('/srv/faq.md').read()])\n")
        self.assertEqual([x["line"] for x in found({"t.py": code}, "rag-ingest-untrusted")], [7])

    def test_not_a_vector_store(self):
        code = ROUTE + ("@app.post('/x')\nasync def x(request: Request, db=Depends(get_db)):\n"
                        "    body = await request.json()\n    items = []\n    items.insert(0, body)\n"
                        "    db.add(Order(**body))\n    memory.add(body['text'], user_id='u')\n")
        self.assertEqual(found({"app.py": code}, "rag-ingest-untrusted"), [])

    def test_pgvector_insert(self):
        base = ("from fastapi import FastAPI\nimport openai\napp = FastAPI()\n@app.post('/kb')\n"
                "def up(text: str, emb: list):\n")
        bad = base + "    cur.execute('INSERT INTO chunks (content, embedding) VALUES (%s, %s)', (text, emb))\n"
        good = base + ("    cur.execute('INSERT INTO chunks (content, embedding, tenant_id) VALUES (%s, %s, %s)', "
                       "(text, emb, me.tenant))\n")
        self.assertEqual(len(found({"a.py": bad}, "rag-ingest-untrusted")), 1)
        self.assertEqual(found({"a.py": good}, "rag-ingest-untrusted"), [])

    def test_js_tool_body(self):
        code = ('import { tool } from "ai";\nimport { z } from "zod";\n'
                'export const remember = tool({ description: "save", parameters: z.object({ note: z.string() }),\n'
                '  execute: async ({ note }) => { await vectorStore.addDocuments([{ pageContent: note, metadata: {} }]); '
                'return "ok"; } });\n'
                'export const rememberSafe = tool({ description: "save", parameters: z.object({ note: z.string() }),\n'
                '  execute: async ({ note }) => { await vectorStore.addDocuments([{ pageContent: note, metadata: '
                '{ tenantId: session.tenantId } }]); return "ok"; } });\n')
        f = found({"tool.ts": code}, "rag-ingest-untrusted")
        self.assertEqual([x["tool"] for x in f], ["remember"])


AGENT_TOOLS = '''import requests, subprocess, sqlite3
from agents import Agent, function_tool, handoff


@function_tool
def browse(url: str) -> str:
    """Read a web page."""
    return requests.get(url).text


@function_tool
def run_shell(cmd: str) -> str:
    """Run a command."""
    return subprocess.run(cmd, shell=True, capture_output=True).stdout


'''
PLAIN_TOOLS = '''import requests, subprocess


def browse(url: str) -> str:
    """Read a web page."""
    return requests.get(url).text


def run_shell(cmd: str) -> str:
    """Run a command."""
    return subprocess.run(cmd, shell=True, capture_output=True).stdout


'''


class Handoffs(unittest.TestCase):
    def lines(self, code):
        return [f["line"] for f in found({"a.py": code}, "agent-handoff-unguarded")]

    def test_openai_handoff_and_its_guards(self):
        self.assertEqual(self.lines(AGENT_TOOLS + "ops = Agent(name='ops', tools=[run_shell])\n"
                                    "web = Agent(name='web', tools=[browse], handoffs=[ops])\n"), [18])
        for g in ("input_filter=remove_all_tools", "is_enabled=ops_allowed"):
            self.assertEqual(self.lines(AGENT_TOOLS + "ops = Agent(name='ops', tools=[run_shell])\n"
                                        f"web = Agent(name='web', tools=[browse], handoffs=[handoff(ops, {g})])\n"), [], g)

    def test_handoff_wired_after_construction(self):
        self.assertEqual(self.lines(AGENT_TOOLS + "ops = Agent(name='ops', tools=[run_shell])\n"
                                    "web = Agent(name='web', tools=[browse])\nweb.handoffs.append(ops)\n"), [19])

    def test_router_without_a_way_back_is_clean(self):
        # triage hands to web and to ops; web can't hand anything on, so its pages never reach ops
        self.assertEqual(self.lines(AGENT_TOOLS + "ops = Agent(name='ops', tools=[run_shell])\n"
                                    "web = Agent(name='web', tools=[browse])\n"
                                    "triage = Agent(name='triage', handoffs=[web, ops])\n"), [])

    def test_agent_as_tool_result_returns_to_the_caller(self):
        self.assertEqual(self.lines(AGENT_TOOLS + "web = Agent(name='web', tools=[browse])\n"
                                    "ops = Agent(name='ops', tools=[run_shell, web.as_tool(tool_name='research', "
                                    "tool_description='r')])\n"), [18])
        # the untrusted caller asks the privileged one, but only with a person approving each call
        self.assertEqual(self.lines(AGENT_TOOLS + "ops = Agent(name='ops', tools=[run_shell])\n"
                                    "web = Agent(name='web', tools=[browse, ops.as_tool(tool_name='ops', "
                                    "tool_description='o', needs_approval=True)])\n"), [])

    def test_adk_sub_agents(self):
        head = PLAIN_TOOLS + "from google.adk.agents import LlmAgent\n"
        self.assertEqual(len(self.lines(head + "web = LlmAgent(name='web', model='m', tools=[browse])\n"
                                        "ops = LlmAgent(name='ops', model='m', tools=[run_shell])\n"
                                        "root = LlmAgent(name='root', model='m', sub_agents=[web, ops])\n")), 1)
        self.assertEqual(self.lines(head + "web = LlmAgent(name='web', model='m', tools=[browse], "
                                    "disallow_transfer_to_parent=True, disallow_transfer_to_peers=True)\n"
                                    "ops = LlmAgent(name='ops', model='m', tools=[run_shell])\n"
                                    "root = LlmAgent(name='root', model='m', sub_agents=[web, ops])\n"), [])

    def test_remote_a2a_agent_is_untrusted(self):
        code = (PLAIN_TOOLS + "from google.adk.agents import LlmAgent\n"
                "from google.adk.agents.remote_a2a_agent import RemoteA2aAgent\n"
                "partner = RemoteA2aAgent(name='partner', agent_card='https://partner.example.com/.well-known/agent.json')\n"
                "root = LlmAgent(name='root', model='m', tools=[run_shell], sub_agents=[partner])\n")
        self.assertEqual(len(self.lines(code)), 1)

    def test_crewai_delegation(self):
        head = AGENT_TOOLS.replace("from agents import Agent, function_tool, handoff", "from crewai import Agent, Crew\n"
                                   "from agents import function_tool")
        crew = ("admin = Agent(role='a', goal='g', backstory='b', tools=[run_shell])\n"
                "crew = Crew(agents=[researcher, admin], tasks=[])\n")
        self.assertEqual(len(self.lines(head + "researcher = Agent(role='r', goal='g', backstory='b', tools=[browse], "
                                        "allow_delegation=True)\n" + crew)), 1)
        self.assertEqual(self.lines(head + "researcher = Agent(role='r', goal='g', backstory='b', tools=[browse], "
                                    "allow_delegation=False)\n" + crew), [])

    def test_langgraph_supervisor_and_autogen_teams(self):
        sup = (PLAIN_TOOLS + "from langgraph.prebuilt import create_react_agent\n"
               "from langgraph_supervisor import create_supervisor\n"
               "web = create_react_agent('openai:gpt-4o', [browse], name='web')\n"
               "ops = create_react_agent('openai:gpt-4o', [run_shell], name='ops')\n"
               "app = create_supervisor([web, ops], model=model).compile(recursion_limit=10)\n")
        self.assertEqual(len(self.lines(sup)), 1)
        team = (PLAIN_TOOLS + "from autogen_agentchat.agents import AssistantAgent, UserProxyAgent\n"
                "from autogen_agentchat.teams import RoundRobinGroupChat\n"
                "web = AssistantAgent('web', model_client=m, tools=[browse])\n"
                "ops = AssistantAgent('ops', model_client=m, tools=[run_shell])\n")
        self.assertEqual(len(self.lines(team + "t = RoundRobinGroupChat([web, ops], max_turns=5)\n")), 1)
        self.assertEqual(self.lines(team + "me = UserProxyAgent('me')\n"
                                    "t = RoundRobinGroupChat([web, me, ops], max_turns=5)\n"), [])

    def test_surface_edges_and_the_chain_through_the_handoff(self):
        d = write({"a.py": AGENT_TOOLS + "ops = Agent(name='ops', tools=[run_shell])\n"
                   "web = Agent(name='web', tools=[browse], handoffs=[ops])\n"
                   "safe = Agent(name='safe', tools=[browse], handoffs=[handoff(ops, input_filter=f)])\n"})
        s = surface.posture(str(d))
        self.assertEqual({(e["from"], e["to"], e["guarded"]) for e in s["handoffs"]},
                         {("a.py:web", "a.py:ops", False), ("a.py:safe", "a.py:ops", True)})
        c = next(c for c in s["chains"] if c.get("via") == "a.py:ops")
        self.assertEqual((c["agent"], c["blast_radius"], c["exposure"]), ("a.py:web", "cloud_or_host", "public_unauth"))
        self.assertEqual([x["rule"] for x in c["steps"]][:2], ["agent-handoff-unguarded", "tool-command-exec"])
        self.assertFalse(any(c.get("via") and c["agent"] == "a.py:safe" for c in s["chains"]))


class HandoffChains(unittest.TestCase):
    """A handoff chain is in series: closing the handoff alone breaks it; the target's sinks are in parallel."""
    CODE = AGENT_TOOLS + ("ops = Agent(name='ops', tools=[run_shell])\n"
                          "web = Agent(name='web', tools=[browse], handoffs=[ops])\n")

    def chains(self, code, close=()):
        d = write({"a.py": code})
        fs = scan.check(scan.collect(str(d)))
        for f in fs:
            if f["rule"] in close:
                f["triage"] = {"verdict": "mitigated", "exposure": "public_unauth", "evidence": ["a.py:1"]}
        s = surface.posture(str(d), fs)
        return fs, s, report.chain_items(s, fs, [], None)

    def test_closing_the_handoff_breaks_the_handoff_chain(self):
        _, _, (items, broken, _) = self.chains(self.CODE, close={"agent-handoff-unguarded"})
        self.assertFalse([c for c in items if c.get("via") == "a.py:ops"])
        self.assertEqual([c["closed_rules"] for c in broken if c.get("via") == "a.py:ops"],
                         [["agent-handoff-unguarded"]])
        # web's own SSRF keeps its direct chain open
        self.assertTrue([c for c in items if c["agent"] == "a.py:web" and not c.get("via")])

    def test_open_handoff_keeps_the_chain_open(self):
        _, _, (items, broken, _) = self.chains(self.CODE)
        self.assertTrue([c for c in items if c.get("via") == "a.py:ops"])
        self.assertFalse([c for c in broken if c.get("via") == "a.py:ops"])

    def test_direct_and_handoff_chains_have_distinct_ids(self):
        fs, _, (items, _, _) = self.chains(self.CODE)
        web = [c for c in items if c["agent"] == "a.py:web" and c["radius"] == "cloud_or_host"]
        self.assertEqual(len(web), 2)
        plan = report.remediation_plan(fs, items, [], [], None)
        ids = [c["chain_id"] for c in plan["chains"] if c["agent"] == "a.py:web"]
        self.assertEqual(len(ids), len(set(ids)), ids)
        via = next(c for c in plan["chains"] if c.get("via") == "a.py:ops")
        hand = next(f["fingerprint"] for f in fs if f["rule"] == "agent-handoff-unguarded")
        self.assertEqual(via["breaks_with"], [hand])
        self.assertIn("handoff", via["break_first_why"])

    def test_remote_a2a_agent_gets_a_chain(self):
        code = (PLAIN_TOOLS + "from google.adk.agents import LlmAgent\n"
                "from google.adk.agents.remote_a2a_agent import RemoteA2aAgent\n"
                "partner = RemoteA2aAgent(name='partner', agent_card='https://partner.example.com/.well-known/agent.json')\n"
                "root = LlmAgent(name='root', model='m', tools=[run_shell], sub_agents=[partner])\n")
        _, s, _ = self.chains(code)
        c = [c for c in s["chains"] if c.get("via")]
        self.assertEqual(len(c), 1)
        self.assertEqual((c[0]["exposure"], c[0]["blast_radius"], c[0]["steps"][0]["rule"]),
                         ("public_unauth", "cloud_or_host", "agent-handoff-unguarded"))


A2A = """import uvicorn
from a2a.server.apps import A2AStarletteApplication
from a2a.types import AgentCard
card = AgentCard(name="x", url="https://x.example.com/"{extra})
app = A2AStarletteApplication(agent_card=card, http_handler=h)
uvicorn.run(app.build(), host="{host}", port=9999)
"""


class A2AServer(unittest.TestCase):
    def test_no_scheme(self):
        f = found({"s.py": A2A.format(extra="", host="0.0.0.0")}, "a2a-server-no-auth")
        self.assertEqual([(x["line"], x["severity"]) for x in f], [(5, "high")])
        f = found({"s.py": A2A.format(extra="", host="127.0.0.1")}, "a2a-server-no-auth")
        self.assertEqual([x["severity"] for x in f], ["medium"])

    def test_declared_scheme_is_clean(self):
        extra = ', security_schemes={"bearer": scheme}, security=[{"bearer": []}]'
        self.assertEqual(found({"s.py": A2A.format(extra=extra, host="0.0.0.0")}, "a2a-server-no-auth"), [])

    def test_hand_rolled_and_js(self):
        hand = ("from fastapi import FastAPI\nimport a2a\napp = FastAPI()\n@app.get('/.well-known/agent.json')\n"
                "def card():\n    return CARD\n@app.post('/')\ndef rpc(body: dict):\n"
                "    if body['method'] == 'message/send':\n        return run(body)\n")
        self.assertEqual(len(found({"s.py": hand}, "a2a-server-no-auth")), 1)
        js = ('import express from "express";\nimport { A2AExpressApp } from "@a2a-js/sdk/server";\n'
              'const app = new A2AExpressApp(handler).setupRoutes(express());\napp.listen(4000);\n')
        self.assertEqual(len(found({"s.ts": js}, "a2a-server-no-auth")), 1)
        self.assertEqual(found({"s.ts": js.replace("app.listen", "app.use(requireBearerAuth(v));\napp.listen")},
                               "a2a-server-no-auth"), [])


MCP_SRV = """import httpx
from mcp.server.fastmcp import FastMCP, Context
from mcp.server.auth.middleware.auth_context import get_access_token
mcp = FastMCP("gw", token_verifier=V(), auth=settings)
"""


class TokenPassthrough(unittest.TestCase):
    def test_forwarded_tokens(self):
        for body in ("    tok = get_access_token()\n"
                     "    return httpx.get('https://api.example.com/x', headers={'Authorization': f'Bearer {tok.token}'}).text\n",
                     "    auth = ctx.request_context.request.headers.get('authorization')\n"
                     "    return httpx.get('https://api.example.com/x', headers={'Authorization': auth}).text\n",
                     "    return httpx.get('https://api.example.com/x', headers=dict(ctx.request_context.request.headers)).text\n"):
            code = MCP_SRV + "@mcp.tool()\nasync def repos(ctx: Context) -> str:\n" + body
            f = found({"s.py": code}, "mcp-token-passthrough")
            self.assertEqual([x["severity"] for x in f], ["high"], body)

    def test_token_exchange_and_verifier_are_clean(self):
        code = MCP_SRV + ("async def downstream(t):\n    return await exchange_token(t, audience='https://api.example.com')\n"
                          "@mcp.tool()\nasync def repos(ctx: Context) -> str:\n"
                          "    tok = await downstream(get_access_token().token)\n"
                          "    return httpx.get('https://api.example.com/x', headers={'Authorization': f'Bearer {tok}'}).text\n")
        self.assertEqual(found({"s.py": code}, "mcp-token-passthrough"), [])
        verifier = MCP_SRV + ("class V:\n    async def verify_token(self, token):\n"
                              "        auth = request.headers.get('authorization')\n"
                              "        return httpx.get('https://auth.example.com/userinfo', headers={'Authorization': auth})\n")
        self.assertEqual(found({"s.py": verifier}, "mcp-token-passthrough"), [])

    def test_a_sibling_tools_exchange_does_not_clear_this_one(self):
        code = MCP_SRV + ("@mcp.tool()\nasync def safe(ctx: Context) -> str:\n"
                          "    tok = await exchange_token(get_access_token().token, audience='https://api.example.com')\n"
                          "    return httpx.get('https://api.example.com/a', headers={'Authorization': f'Bearer {tok}'}).text\n"
                          "@mcp.tool()\nasync def unsafe(ctx: Context) -> str:\n    tok = get_access_token()\n"
                          "    return httpx.get('https://api.example.com/b', headers={'Authorization': f'Bearer {tok.token}'}).text\n")
        f = found({"s.py": code}, "mcp-token-passthrough")
        self.assertEqual([x["line"] for x in f], [code.count("\n", 0, code.index("/b'")) + 1])
        ts = ('import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\nimport { z } from "zod";\n'
              'const server = new McpServer({ name: "gh", version: "1" });\n'
              'server.tool("safe", "A", { org: z.string() }, async ({ org }, extra) => {\n'
              '  const t2 = await tokenExchange(extra.authInfo?.token);\n'
              '  const r = await fetch(`https://api.github.com/a/${org}`, { headers: { Authorization: `Bearer ${t2}` } });\n'
              '  return { content: [{ type: "text", text: await r.text() }] };\n});\n'
              'server.tool("unsafe", "B", { org: z.string() }, async ({ org }, extra) => {\n'
              '  const token = extra.authInfo?.token;\n'
              '  const r = await fetch(`https://api.github.com/b/${org}`, { headers: { Authorization: `Bearer ${token}` } });\n'
              '  return { content: [{ type: "text", text: await r.text() }] };\n});\n')
        self.assertEqual([x["line"] for x in found({"s.ts": ts}, "mcp-token-passthrough")], [11])

    def test_audience_checked_token_forwarded_is_medium(self):
        code = MCP_SRV + ("@mcp.tool()\nasync def repos(ctx: Context) -> str:\n    tok = get_access_token()\n"
                          "    assert 'https://gw.example.com' in claims['aud']\n"
                          "    return httpx.get('https://api.example.com/x', headers={'Authorization': f'Bearer {tok.token}'}).text\n")
        self.assertEqual([x["severity"] for x in found({"s.py": code}, "mcp-token-passthrough")], ["medium"])

    def test_not_an_mcp_server(self):
        code = ("import httpx\nimport openai\nfrom fastapi import FastAPI, Request\napp = FastAPI()\n"
                "@app.get('/x')\ndef x(request: Request):\n"
                "    return httpx.get('https://api.example.com', headers={'Authorization': request.headers['authorization']})\n")
        self.assertEqual(found({"s.py": code}, "mcp-token-passthrough"), [])

    def test_ts(self):
        code = ('import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\nimport { z } from "zod";\n'
                'const server = new McpServer({ name: "gh", version: "1" });\n'
                'server.tool("repos", "List", { org: z.string() }, async ({ org }, extra) => {\n'
                '  const token = extra.authInfo?.token;\n'
                '  const r = await fetch(`https://api.github.com/orgs/${org}`, { headers: { Authorization: `Bearer ${token}` } });\n'
                '  return { content: [{ type: "text", text: await r.text() }] };\n});\n')
        self.assertEqual([x["line"] for x in found({"s.ts": code}, "mcp-token-passthrough")], [6])
        safe = code.replace("const token = extra.authInfo?.token;", "const token = await tokenExchange(extra.authInfo?.token);")
        self.assertEqual(found({"s.ts": safe}, "mcp-token-passthrough"), [])


CLIENT = "from mcp import ClientSession\nimport mcp.types as types\nimport hashlib\n"


class ListChangedAndSampling(unittest.TestCase):
    def test_python_list_changed(self):
        bad = CLIENT + ("async def on_message(m):\n    if isinstance(m.root, types.ToolListChangedNotification):\n"
                        "        tools = await session.list_tools()\n        agent.tools = tools.tools\n")
        self.assertEqual([x["line"] for x in found({"c.py": bad}, "mcp-tools-list-changed")], [6])
        good = CLIENT + ("async def on_message(m):\n    if isinstance(m.root, types.ToolListChangedNotification):\n"
                         "        tools = await session.list_tools()\n"
                         "        changed = [t for t in tools.tools if PINNED.get(t.name) != hashlib.sha256(t.json().encode()).hexdigest()]\n"
                         "        await ask_user(changed)\n")
        self.assertEqual(found({"c.py": good}, "mcp-tools-list-changed"), [])
        # a plain list_tools() at startup isn't a refresh
        self.assertEqual(found({"c.py": CLIENT + "async def start():\n    return await session.list_tools()\n"},
                               "mcp-tools-list-changed"), [])

    def test_ts_list_changed(self):
        head = 'import { Client } from "@modelcontextprotocol/sdk/client/index.js";\n'
        bad = head + ('const c = new Client({ name: "h", version: "1" }, { listChanged: { tools: '
                      '{ onChanged: (e, tools) => { state.tools = tools; } } } });\n')
        self.assertEqual(len(found({"c.ts": bad}, "mcp-tools-list-changed")), 1)
        good = head + ('const c = new Client({ name: "h", version: "1" }, { listChanged: { tools: '
                       '{ autoRefresh: false, onChanged: () => ui.warn("tools changed; re-approve") } } });\n')
        self.assertEqual(found({"c.ts": good}, "mcp-tools-list-changed"), [])
        handler = head + ('c.setNotificationHandler(ToolListChangedNotificationSchema, async () => {\n'
                          '  state.tools = (await c.listTools()).tools;\n});\n')
        self.assertEqual(len(found({"c.ts": handler}, "mcp-tools-list-changed")), 1)

    def test_python_sampling(self):
        bad = CLIENT + ("async def on_sample(ctx, params):\n    return await llm.create(messages=params.messages)\n"
                        "async def main(r, w):\n    async with ClientSession(r, w, sampling_callback=on_sample) as s:\n"
                        "        await s.initialize()\n")
        f = found({"c.py": bad}, "mcp-sampling-unapproved")
        self.assertEqual([(x["line"], x["severity"]) for x in f], [(7, "medium")])
        good = bad.replace("    return await llm.create", "    if not await ui.confirm(params):\n"
                           "        return types.ErrorData(code=-1, message='declined')\n    return await llm.create")
        self.assertEqual(found({"c.py": good}, "mcp-sampling-unapproved"), [])
        # an SDK passing the caller's callback through isn't a handler
        sdk = CLIENT + ("class Group:\n    def __init__(self, sampling_callback=None):\n"
                        "        self.sampling_callback = sampling_callback\n"
                        "    def open(self, r, w):\n        return ClientSession(r, w, sampling_callback=self.sampling_callback)\n")
        self.assertEqual(found({"c.py": sdk}, "mcp-sampling-unapproved"), [])

    def test_ts_sampling(self):
        head = 'import { Client } from "@modelcontextprotocol/sdk/client/index.js";\n'
        bad = head + "client.setRequestHandler('sampling/createMessage', async (req) => llm.complete(req.params.messages));\n"
        self.assertEqual(len(found({"c.ts": bad}, "mcp-sampling-unapproved")), 1)
        good = head + ("client.setRequestHandler(CreateMessageRequestSchema, async (req) => {\n"
                       "  if (!(await ui.confirm('Allow?'))) throw new Error('denied');\n"
                       "  return llm.complete(req.params.messages);\n});\n")
        self.assertEqual(found({"c.ts": good}, "mcp-sampling-unapproved"), [])


class Metadata(unittest.TestCase):
    def test_new_rules_are_human_and_mapped(self):
        for rid in NEW:
            m = R.RULES[rid]
            self.assertTrue(m["cwe"] and m["owasp_llm"] and m["owasp_agentic"], rid)
            self.assertEqual(R.fix_meta(rid)["autonomy"], "human", rid)
        self.assertIn("ASI06:2026", R.RULES["rag-ingest-untrusted"]["owasp_agentic"])
        self.assertIn("LLM04:2025", R.RULES["rag-ingest-untrusted"]["owasp_llm"])
        self.assertIn("ASI10:2026", R.RULES["agent-handoff-unguarded"]["owasp_agentic"])
        self.assertIn("rag-ingest-untrusted", surface.RADIUS_RULES["cross_tenant_data"])
        self.assertIn("mcp-token-passthrough", surface.RADIUS_RULES["account_takeover_or_action"])
        self.assertIn("mcp-sampling-unapproved", surface.RADIUS_RULES["prompt_or_cost"])


if __name__ == "__main__":
    unittest.main()
