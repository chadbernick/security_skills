"""A small synthetic Next.js App Router + GraphQL app ("NextShop"), written to a folder when the benchmark runs.

None of the well-known intentionally vulnerable apps uses the App Router, server actions, middleware matchers or
NEXT_PUBLIC_ variables, so this covers those rules. It's synthetic: the same people wrote the app and its answer
key, so bench.py scores it apart from the real apps, and it can show regressions but not real-world recall.

Like tests/fixture_src.py, the risky calls and the fake secret are split strings, so no complete vulnerable file
is stored and the skill zips cleanly past antivirus and mail scanners. Nothing here is ever run; it's only read.
Each weakness has a safe twin nearby, so false positives show up too.
"""
from pathlib import Path

T = {
    "RAW": "$queryRaw" + "Unsafe",
    "INNER": "dangerously" + "SetInnerHTML",
    "STRIPE": "sk_" + "live_" + "51Hx9QzT" + "e4LmPq7R" + "vY2nKw8Z",
    "ACAO": "Access-Control-" + "Allow-Origin",
}

FILES = {
    "package.json": """{
  "name": "nextshop",
  "private": true,
  "dependencies": { "next": "14.2.3", "react": "18.3.1", "@apollo/server": "4.10.0", "@as-integrations/next": "3.0.0",
                    "jsonwebtoken": "9.0.2", "@prisma/client": "5.14.0", "next-auth": "4.24.7" }
}
""",
    ".env.local": "DATABASE_URL=postgres://localhost/nextshop\nNEXT_PUBLIC_STRIPE_SECRET_KEY={STRIPE}\n"
                  "NEXT_PUBLIC_SITE_NAME=NextShop\n",
    "next.config.js": "module.exports = {\n  reactStrictMode: true,\n  productionBrowserSourceMaps: true,\n}\n",
    "middleware.ts": """import {{ withAuth }} from 'next-auth/middleware'
export default withAuth({{}})
export const config = {{ matcher: ['/dashboard/:path*'] }}
""",
    # server action with no session check: every exported function is a public POST endpoint
    "app/actions/projects.ts": """'use server'
import {{ prisma }} from '@/lib/db'

export async function deleteProject(id: string) {{
  await prisma.project.delete({{ where: {{ id }} }})
}}
""",
    # safe twin: checks the session and scopes to the caller's org
    "app/actions/settings.ts": """'use server'
import {{ getServerSession }} from 'next-auth'
import {{ prisma }} from '@/lib/db'

export async function renameProject(id: string, name: string) {{
  const session = await getServerSession()
  if (!session) throw new Error('unauthorized')
  await prisma.project.update({{ where: {{ id, orgId: session.orgId }}, data: {{ name }} }})
}}
""",
    # logged in, but the invoice is loaded by ID alone: any customer reads another org's invoices
    "app/actions/invoices.ts": """'use server'
import {{ getServerSession }} from 'next-auth'
import {{ prisma }} from '@/lib/db'

export async function getInvoice(invoiceId: string) {{
  const session = await getServerSession()
  if (!session) throw new Error('unauthorized')
  return prisma.invoice.findUnique({{ where: {{ id: invoiceId }} }})
}}
""",
    "lib/db.ts": """import {{ PrismaClient }} from '@prisma/client'
export const prisma = new PrismaClient()
// every tenant-owned model carries orgId
export type OrgScoped = {{ orgId: string }}
export const orgFilter = (orgId: string) => ({{ orgId }})
""",
    "app/api/export/route.ts": """import {{ prisma }} from '@/lib/db'

export async function POST(request: Request) {{
  const {{ table }} = await request.json()
  const rows = await prisma.{RAW}(`SELECT * FROM ${{table}} LIMIT 100`)
  return Response.json(rows)
}}
""",
    # safe twin: parameterized
    "app/api/report/route.ts": """import {{ prisma }} from '@/lib/db'

export async function POST(request: Request) {{
  const {{ year }} = await request.json()
  const rows = await prisma.$queryRaw`SELECT * FROM reports WHERE year = ${{Number(year)}}`
  return Response.json(rows)
}}
""",
    "app/api/preview/route.ts": """import {{ NextRequest }} from 'next/server'

export async function GET(request: NextRequest) {{
  const target = request.nextUrl.searchParams.get('url')
  const res = await fetch(target)
  return new Response(await res.text())
}}
""",
    # safe twin: fixed upstream host
    "app/api/rates/route.ts": """export async function GET() {{
  const res = await fetch('https://api.exchangerate.example/latest')
  return Response.json(await res.json())
}}
""",
    "app/api/public/route.ts": """import {{ NextRequest }} from 'next/server'

export async function GET(request: NextRequest) {{
  return new Response('{{}}', {{ headers: {{ '{ACAO}': request.headers.get('origin'),
                                     'Access-Control-Allow-Credentials': 'true' }} }})
}}
""",
    "app/search/page.tsx": """export default function Search({{ searchParams }}: {{ searchParams: {{ q?: string }} }}) {{
  return <div {INNER}={{{{ __html: searchParams.q }}}} />
}}
""",
    "app/api/auth/login/route.ts": """import {{ prisma }} from '@/lib/db'
import {{ compare }} from 'bcryptjs'

export async function POST(request: Request) {{
  const {{ email, password }} = await request.json()
  const user = await prisma.user.findUnique({{ where: {{ email }} }})
  if (!user || !(await compare(password, user.hash))) return new Response('no', {{ status: 401 }})
  return Response.json({{ ok: true }})
}}
""",
    # outside the middleware matcher, and no check in the handler
    "app/api/admin/users/route.ts": """import {{ prisma }} from '@/lib/db'

export async function GET() {{
  return Response.json(await prisma.user.findMany())
}}
""",
    # check-then-write on a coupon with no transaction: parallel requests redeem it many times
    "app/api/coupons/redeem/route.ts": """import {{ getServerSession }} from 'next-auth'
import {{ prisma }} from '@/lib/db'

export async function POST(request: Request) {{
  const session = await getServerSession()
  if (!session) return new Response('no', {{ status: 401 }})
  const {{ code }} = await request.json()
  const coupon = await prisma.coupon.findUnique({{ where: {{ code }} }})
  if (!coupon || coupon.usedAt) return new Response('used', {{ status: 409 }})
  await prisma.wallet.update({{ where: {{ userId: session.userId }}, data: {{ balance: {{ increment: coupon.amount }} }} }})
  await prisma.coupon.update({{ where: {{ code }}, data: {{ usedAt: new Date() }} }})
  return Response.json({{ ok: true }})
}}
""",
    "lib/session.ts": """import jwt from 'jsonwebtoken'

export function readSession(token: string) {{
  return jwt.verify(token, process.env.JWT_SECRET as string)
}}
""",
    "app/api/graphql/route.ts": """import {{ ApolloServer }} from '@apollo/server'
import {{ startServerAndCreateNextHandler }} from '@as-integrations/next'
import {{ resolvers }} from '@/lib/graphql/resolvers'
import {{ typeDefs }} from '@/lib/graphql/schema'

const server = new ApolloServer({{ typeDefs, resolvers, introspection: true }})
const handler = startServerAndCreateNextHandler(server)
export {{ handler as GET, handler as POST }}
""",
    "lib/graphql/schema.ts": """export const typeDefs = `#graphql
  type Order {{ id: ID!, total: Int!, orgId: ID! }}
  type Query {{ order(id: ID!): Order }}
  type Mutation {{ redeemCoupon(code: String!): Boolean }}
`
""",
    # resolvers with no auth or org check
    "lib/graphql/resolvers.ts": """import {{ prisma }} from '@/lib/db'

export const resolvers = {{
  Query: {{
    order: async (_: unknown, {{ id }}: {{ id: string }}) => prisma.order.findUnique({{ where: {{ id }} }}),
  }},
  Mutation: {{
    redeemCoupon: async (_: unknown, {{ code }}: {{ code: string }}) => {{
      const c = await prisma.coupon.findUnique({{ where: {{ code }} }})
      if (c && !c.usedAt) await prisma.coupon.update({{ where: {{ code }}, data: {{ usedAt: new Date() }} }})
      return !!c
    }},
  }},
}}
""",
}


def write(root: Path) -> Path:
    """Write NextShop under root and return its folder."""
    app = Path(root) / "NextShop"
    for rel, text in FILES.items():
        p = app / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        for k, v in T.items():
            text = text.replace("{" + k + "}", v)
        p.write_text(text.replace("{{", "{").replace("}}", "}"))
    return app
