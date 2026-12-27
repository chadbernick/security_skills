"""TypeScript/JavaScript argument flow: a tool's arguments followed into same-file and imported helpers (named,
default, namespace and require imports, tsconfig path aliases), through destructured parameters and object-literal
arguments, three calls deep, only where a tainted value is passed, with guards in the caller counting. Inputs are
written to a temporary directory at run time."""
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE.parent / "bench"))
import helpdesk_fixture as HD  # noqa: E402
import lah_js  # noqa: E402
import scan  # noqa: E402

AI = 'import { tool } from "ai";\nimport { z } from "zod";\n'


def write(files) -> Path:
    d = Path(tempfile.mkdtemp())
    for k, v in files.items():
        (d / k).parent.mkdir(parents=True, exist_ok=True)
        (d / k).write_text(v)
    return d


def run(files):
    return scan.check(scan.collect(str(write(files))))


def hits(files, rule=None):
    return sorted((f["rule"], f["file"], f["line"], f.get("tool")) for f in run(files)
                  if rule is None or f["rule"] == rule)


def ai_tool(call, imports="", name="lookup", param="orderId"):
    return (AI + imports + f'export const {name} = tool({{\n  description: "Look up an order.",\n'
            f'  parameters: z.object({{ {param}: z.string() }}),\n  execute: async ({{ {param} }}) => {call},\n}});\n')


SQL_HELPER = ('import { db } from "./pool";\n'
              'export async function findOrder(orderId: string) {\n'
              '  return db.query(`SELECT * FROM orders WHERE id = ${orderId}`);\n}\n')
SQL = [("sql-string-built", "lib/db.ts", 3, "lookup")]


class SameFileAndImports(unittest.TestCase):
    def test_same_file_helper(self):
        ts = ai_tool("findOrder(orderId)") + ('async function findOrder(id: string) {\n'
                                              '  return db.query(`SELECT * FROM orders WHERE id = ${id}`);\n}\n')
        fs = run({"tools.ts": ts})
        self.assertEqual([(f["rule"], f["line"], f["tool"]) for f in fs], [("sql-string-built", 9, "lookup")])
        self.assertIn("tool 'lookup' (via findOrder in tools.ts)", fs[0]["message"])

    def test_named_and_aliased_imports(self):
        for imp, call in (('import { findOrder } from "./lib/db";\n', "findOrder(orderId)"),
                          ('import { findOrder as fo } from "./lib/db.js";\n', "fo(orderId)"),  # .js names the .ts
                          ('import { findOrder } from "./lib";\n', "findOrder(orderId)")):    # lib/index.ts barrel
            files = {"tools.ts": ai_tool(call, imp), "lib/db.ts": SQL_HELPER,
                     "lib/index.ts": 'export { findOrder } from "./db";\n'}
            self.assertEqual(hits(files), SQL, imp)

    def test_default_import(self):
        for helper in ('export default async function findOrder(id) {\n  return db.query(`SELECT * FROM o '
                       'WHERE id = ${id}`);\n}\n',
                       'export default async (id) => {\n  return db.query(`SELECT * FROM o WHERE id = ${id}`);\n};\n',
                       'const findOrder = async (id) => {\n  return db.query(`SELECT * FROM o WHERE id = ${id}`);\n};'
                       '\nexport default findOrder;\n'):
            files = {"tools.ts": ai_tool("findOrder(orderId)", 'import findOrder from "./lib/db";\n'),
                     "lib/db.ts": helper}
            self.assertEqual(hits(files), [("sql-string-built", "lib/db.ts", 2, "lookup")], helper)

    def test_namespace_import(self):
        files = {"tools.ts": ai_tool("db.findOrder(orderId)", 'import * as db from "./lib/db";\n'),
                 "lib/db.ts": SQL_HELPER}
        self.assertEqual(hits(files), SQL)

    def test_require(self):
        cjs = ('exports.findOrder = async function (id) {\n'
               '  return db.query(`SELECT * FROM o WHERE id = ${id}`);\n};\n')
        mod = ('async function findOrder(id) {\n  return db.query(`SELECT * FROM o WHERE id = ${id}`);\n}\n'
               'module.exports = { findOrder };\n')
        for imp, call, helper in (('const { findOrder } = require("./lib/db");\n', "findOrder(orderId)", cjs),
                                  ('const db = require("./lib/db");\n', "db.findOrder(orderId)", mod)):
            files = {"tools.js": ai_tool(call, imp), "lib/db.js": helper}
            self.assertEqual(hits(files), [("sql-string-built", "lib/db.js", 2, "lookup")], imp)

    def test_tsconfig_path_alias(self):
        cfg = ('{\n  // comments and trailing commas, as tsconfig allows\n  "compilerOptions": {\n'
               '    "baseUrl": ".",\n    "paths": { "@/*": ["src/*"], },\n  },\n}\n')
        files = {"tsconfig.json": cfg, "app/tools.ts": ai_tool("findOrder(orderId)",
                                                                'import { findOrder } from "@/lib/db";\n'),
                 "src/lib/db.ts": SQL_HELPER}
        self.assertEqual(hits(files), [("sql-string-built", "src/lib/db.ts", 3, "lookup")])
        del files["tsconfig.json"]  # no alias: the import doesn't resolve, and nothing is followed
        self.assertEqual(hits(files), [])

    def test_class_method_through_this(self):
        ts = (AI + "class Orders {\n  async find(id: string) {\n    return db.query(`SELECT * FROM o WHERE id = ${id}`);"
              "\n  }\n  tools() {\n    return { lookup: tool({ description: 'x', parameters: z.object({ id: z.string() }),"
              "\n      execute: async ({ id }) => this.find(id) }) };\n  }\n}\n")
        self.assertEqual(hits({"t.ts": ts}), [("sql-string-built", "t.ts", 5, "lookup")])


class ArgumentMapping(unittest.TestCase):
    def test_destructured_params(self):
        helper = ('export async function findOrder({ orderId, limit = 10 }: { orderId: string; limit?: number }) {\n'
                  '  return db.query(`SELECT * FROM o WHERE id = ${orderId} LIMIT ${limit}`);\n}\n')
        files = {"tools.ts": ai_tool("findOrder({ orderId })", 'import { findOrder } from "./lib/db";\n'),
                 "lib/db.ts": helper}
        self.assertEqual(hits(files), [("sql-string-built", "lib/db.ts", 2, "lookup")])

    def test_object_literal_args_map_key_by_key(self):
        helper = ('export async function findOrder({ id, note }) {\n'
                  '  return db.query(`SELECT * FROM o WHERE id = ${id}`);\n}\n')
        imp = 'import { findOrder } from "./lib/db";\n'
        self.assertEqual(hits({"tools.ts": ai_tool("findOrder({ id: orderId, note: 'x' })", imp), "lib/db.ts": helper}),
                         [("sql-string-built", "lib/db.ts", 2, "lookup")])
        # the model's value goes to note, which the query doesn't use
        self.assertEqual(hits({"tools.ts": ai_tool("findOrder({ id: '42', note: orderId })", imp), "lib/db.ts": helper}),
                         [])

    def test_local_propagation_in_handler_and_helper(self):
        ts = (AI + 'export const lookup = tool({ description: "x", parameters: z.object({ orderId: z.string() }),\n'
              '  execute: async (args) => {\n    const { orderId } = args;\n    const key = orderId.trim();\n'
              '    let q;\n    q = key;\n    return run(q);\n  },\n});\n'
              'function run(value) {\n  const sql = `SELECT * FROM o WHERE id = ${value}`;\n'
              '  return db.query(`SELECT * FROM o WHERE id = ${value}`);\n}\n')
        self.assertEqual(hits({"t.ts": ts}), [("sql-string-built", "t.ts", 14, "lookup")])

    def test_three_levels_deep_and_no_further(self):
        def chain(n):
            fns = [f"function f{i}(x) {{\n  return f{i + 1}(x);\n}}\n" for i in range(1, n)]
            fns.append(f"function f{n}(x) {{\n  return db.query(`SELECT * FROM o WHERE id = ${{x}}`);\n}}\n")
            return ai_tool("f1(orderId)") + "".join(fns)
        self.assertEqual([r[0] for r in hits({"t.ts": chain(3)})], ["sql-string-built"])  # tool -> f1 -> f2 -> f3
        self.assertEqual(hits({"t.ts": chain(4)}), [])                                    # f4 is a fourth call

    def test_no_flow_when_the_tainted_value_isnt_passed(self):
        helper = SQL_HELPER
        imp = 'import { findOrder } from "./lib/db";\n'
        for call in ('findOrder("42")', "findOrder(DEFAULT_ID)", "{ const other = 'x'; return findOrder(other); }",
                     "findOrder(`${LIMIT}`)", "log(orderId) && findOrder(1)"):
            self.assertEqual(hits({"tools.ts": ai_tool(call, imp), "lib/db.ts": helper}), [], call)
        # a helper nobody passes the argument to isn't read as a sink at all
        self.assertEqual(hits({"tools.ts": ai_tool("orderId", imp), "lib/db.ts": helper}), [])

    def test_mcp_handler_by_reference_and_dispatcher(self):
        srv = ('import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\nimport { z } from "zod";\n'
               'import fs from "node:fs/promises";\nconst server = new McpServer({ name: "s", version: "1" });\n'
               'const readHandler = async (args: { path: string }) => readIt(args.path);\n'
               'async function readIt(p: string) {\n  return fs.readFile(p, "utf8");\n}\n'
               'server.registerTool("read", { description: "r", inputSchema: { path: z.string() } }, readHandler);\n')
        self.assertEqual(hits({"s.ts": srv}), [("path-join-unsafe", "s.ts", 7, "read")])
        low = ('import { Server } from "@modelcontextprotocol/sdk/server/index.js";\n'
               'import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";\n'
               'import { runIt } from "./ops";\nconst server = new Server({ name: "s", version: "1" });\n'
               'server.setRequestHandler(CallToolRequestSchema, async (request) => {\n'
               '  const { name, arguments: args } = request.params;\n  return runIt(args.command);\n});\n')
        ops = 'import { exec } from "node:child_process";\nexport function runIt(cmd) {\n  return exec(cmd);\n}\n'
        self.assertEqual(hits({"s.ts": low, "ops.ts": ops}), [("tool-command-exec", "ops.ts", 3, "CallTool handler")])

    def test_mcp_tool_without_arguments_isnt_followed(self):
        srv = ('import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
               'import { exec } from "node:child_process";\nconst server = new McpServer({ name: "s", version: "1" });\n'
               'server.tool("whoami", "Who is calling", async (extra) => run(extra.sessionId));\n'
               'function run(x) {\n  return exec(x);\n}\n')
        self.assertEqual(hits({"s.ts": srv}), [])


class GuardsAndSinks(unittest.TestCase):
    READ = 'import fs from "node:fs";\nexport function readDoc(p: string) {\n  return fs.readFileSync(p, "utf8");\n}\n'

    def test_path_guard_in_the_caller(self):
        imp = 'import { readDoc } from "./lib/files";\nimport { validatePath } from "./lib/guard";\n'
        bad = ai_tool("readDoc(path)", imp, param="path")
        good = ai_tool("readDoc(await validatePath(path))", imp, param="path")
        rel = ai_tool("{ const full = path.resolve(BASE, file); if (path.relative(BASE, full).startsWith('..')) "
                      "throw new Error('no'); return readDoc(full); }", imp, param="file")
        guard = "export async function validatePath(p) { return p; }\n"
        self.assertEqual(hits({"t.ts": bad, "lib/files.ts": self.READ, "lib/guard.ts": guard}),
                         [("path-join-unsafe", "lib/files.ts", 3, "lookup")])
        self.assertEqual(hits({"t.ts": good, "lib/files.ts": self.READ, "lib/guard.ts": guard}), [])
        self.assertEqual(hits({"t.ts": rel, "lib/files.ts": self.READ, "lib/guard.ts": guard}), [])

    def test_one_unguarded_path_is_enough(self):
        imp = 'import { readDoc } from "./lib/files";\nimport { validatePath } from "./lib/guard";\n'
        ts = (ai_tool("readDoc(await validatePath(path))", imp, name="safe", param="path") +
              ai_tool("readDoc(path)", "", name="unsafe", param="path").replace(AI, ""))
        fs = run({"t.ts": ts, "lib/files.ts": self.READ, "lib/guard.ts": "export function validatePath(p) {}\n"})
        # the finding names the caller that skips the guard, not the guarded one sorted first
        self.assertEqual([(f["rule"], f["tool"]) for f in fs], [("path-join-unsafe", "unsafe")])
        self.assertNotIn("(and 1 more)", fs[0]["message"])

    def test_url_guard_and_fixed_host_in_the_caller(self):
        net = 'export async function get(u: string) {\n  const r = await fetch(u);\n  return r.text();\n}\n'
        imp = 'import { get } from "./net";\n'
        self.assertEqual(hits({"t.ts": ai_tool("get(url)", imp, param="url"), "net.ts": net}),
                         [("unsafe-fetch-ssrf", "net.ts", 2, "lookup")])
        allow = ai_tool("{ if (!ALLOWED_HOSTS.has(new URL(url).hostname)) throw new Error('no'); return get(url); }",
                        imp, param="url")
        self.assertEqual(hits({"t.ts": allow, "net.ts": net}), [("ssrf-redirect-follow", "net.ts", 2, "lookup")])
        for call in ("get(`${API_BASE}/orders/${url}`)", "get(`https://orders.internal/v1/${url}`)",
                     "get(BASE + encodeURIComponent(url))"):
            self.assertEqual(hits({"t.ts": ai_tool(call, imp, param="url"), "net.ts": net}), [], call)

    def test_regexp_exec_is_not_a_shell(self):
        ts = ai_tool("check(host)", param="host") + ('function check(h) {\n  const m = /^[a-z.]+$/.exec(h);\n'
                                                    '  return RX.exec(h) || child_process.exec(h);\n}\n')
        self.assertEqual(hits({"t.ts": ts}), [("tool-command-exec", "t.ts", 10, "lookup")])

    def test_attribution(self):
        f = run({"tools.ts": ai_tool("findOrder(orderId)", 'import { findOrder } from "./lib/db";\n'),
                 "lib/db.ts": SQL_HELPER})[0]
        self.assertEqual((f["file"], f["line"], f["tool"]), ("lib/db.ts", 3, "lookup"))
        self.assertTrue(f["message"].startswith("tool 'lookup' (via findOrder in lib/db.ts) builds SQL"))
        self.assertEqual(f["via"], ["findOrder (lib/db.ts:2)"])
        f = run({"examples/tools.ts": ai_tool("findOrder(orderId)", 'import { findOrder } from "../lib/db";\n'),
                 "lib/db.ts": SQL_HELPER})[0]
        self.assertEqual(f.get("exposure_hint"), "dev_only")  # only example code reaches it


class HelpDeskTwins(unittest.TestCase):
    def test_ts_helpers_and_their_twins(self):
        d = HD.write(Path(tempfile.mkdtemp()))
        fs = [f for f in scan.check(scan.collect(str(d))) if f["file"].startswith("web/lib/")]
        got = sorted((f["rule"], f["file"], f["line"], f["tool"]) for f in fs)
        self.assertEqual(got, [("sql-string-built", "web/lib/orders.ts", 4, "lookupOrder"),
                               ("tool-file-write", "web/lib/exports.ts", 7, "exportNotes"),
                               ("unsafe-fetch-ssrf", "web/lib/net.ts", 4, "readPage")])
        self.assertFalse([f for f in fs if f["tool"] in ("lookupOrderSafe", "readStatus", "exportNotesSafe")])


class Scanner(unittest.TestCase):
    def test_mask_keeps_offsets_and_template_expressions(self):
        s = 'const a = "x(y" + `t ${f(`in ${g(b)}`)} u` + \'z\';\nfoo(a)'
        m = lah_js.mask(s)
        self.assertEqual(len(m), len(s))
        self.assertEqual(m.count("\n"), 1)
        self.assertNotIn("x(y", m)
        self.assertIn("${f(", m)
        self.assertIn("${g(b)}", m)

    def test_mask_skips_regex_literals(self):
        for s in ('const e = s.replace(/"/g, "&quot;");\nexport function after(a) { return a; }\n',
                  "const r = /`/;\nexport function after(a) { return a; }\n",
                  "if (ok) return /'[a-z/]+'/.test(x);\nexport function after(a) { return a; }\n"):
            m = lah_js.mask(s)
            self.assertEqual(len(m), len(s))
            self.assertIn("export function after(a) { return a; }", m, s)
            self.assertIn("after", lah_js.JsMod("x.ts", s).funcs, s)
        # division and JSX closing tags are not regex literals
        self.assertEqual(lah_js.mask('x = a / b; y = c / d; z = "q";'), 'x = a / b; y = c / d; z = " ";')
        self.assertEqual(lah_js.mask('<a>x</a>; "s"'), '<a>x</a>; " "')

    def test_a_write_through_path_join_is_one_finding(self):
        ts = ai_tool("save(orderId)", 'import fs from "node:fs";\nimport path from "node:path";\n') + \
            'function save(n) {\n  fs.writeFileSync(path.join("/srv/out", n), "x");\n}\n'
        self.assertEqual([r for r, *_ in hits({"t.ts": ts})], ["tool-file-write"])
        body = ai_tool('fs.writeFileSync(path.join("/srv/out", orderId), "x")',
                       'import fs from "node:fs";\nimport path from "node:path";\n')
        self.assertEqual([r for r, *_ in hits({"t.ts": body})], ["tool-file-write"])

    def test_loose_tsconfig(self):
        self.assertEqual(lah_js.loose_json('{"a": "http://x", // c\n /* d */ "b": [1, 2,],}'),
                         {"a": "http://x", "b": [1, 2]})

    def test_linear_on_large_inputs(self):
        big = ("const s = `" + "${x}" * 20000 + "`;\n" + "x = 'a\\'b' + \"c\";\n" * 20000 +
               "import {" + " a," * 5000 + "\n" + "f(" * 3000 + ")" * 3000 + "\n")
        t = time.time()
        mod = lah_js.JsMod("big.ts", big)
        mod.local_taint(0, len(big), {"x"})
        list(mod.calls(0, len(big)))
        self.assertLess(time.time() - t, 10)


if __name__ == "__main__":
    unittest.main()
