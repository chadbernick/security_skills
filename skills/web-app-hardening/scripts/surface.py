#!/usr/bin/env python3
"""web-app-hardening surface: map a repo's attack surface before reading any code in depth. Read-only, local,
standard library only.

What it reports
  - Stack: frameworks and security libraries from manifests (package.json, requirements*.txt, pyproject.toml,
    Pipfile, pom.xml, build.gradle, composer.json, go.mod, Gemfile).
  - Routes: method, path, file:line, the auth-looking middleware visible near the route, whether the path takes
    an ID, and whether it changes state. Express/Koa/Fastify/Hono, NestJS, Next.js (app and pages routers, server
    actions), Flask, FastAPI, Django, Spring, Laravel, Go (net/http, gin, echo, chi).
  - Recon surface: API docs, GraphQL, actuator, committed .env files and source maps, Next.js middleware matchers.
  - Gaps: auth and money routes with no rate-limit library, cookie sessions with no CSRF library, no
    security-headers library, webhook routes with no visible signature check, GraphQL with no depth/cost limit.
  - Route files ranked for the agent's authorization review (state-changing and ID-taking routes first).

Route detection is pattern-based: it misses routes registered dynamically, and the auth column is a hint from
the same line or nearby decorators, never proof. The agent confirms both (cookbook/triage.md).

Usage
  surface.py --repo DIR [--format md|json] [--out FILE] [--max-files 20]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scan as S  # noqa: E402

FRAMEWORKS = {
    # npm
    "express": "Express", "koa": "Koa", "fastify": "Fastify", "hono": "Hono", "@nestjs/core": "NestJS",
    "next": "Next.js", "nuxt": "Nuxt", "@remix-run/node": "Remix", "@sveltejs/kit": "SvelteKit",
    "@apollo/server": "Apollo GraphQL", "apollo-server": "Apollo GraphQL", "graphql-yoga": "GraphQL Yoga",
    "express-graphql": "express-graphql", "mercurius": "Mercurius GraphQL", "react": "React", "@angular/core": "Angular",
    "vue": "Vue", "socket.io": "Socket.IO",
    # python
    "flask": "Flask", "django": "Django", "fastapi": "FastAPI", "djangorestframework": "Django REST framework",
    "starlette": "Starlette", "strawberry-graphql": "Strawberry GraphQL", "graphene": "Graphene GraphQL",
    "graphene-django": "Graphene GraphQL", "tornado": "Tornado", "aiohttp": "aiohttp",
    # java
    "spring-boot-starter-web": "Spring Boot", "spring-boot-starter-webflux": "Spring WebFlux",
    "spring-boot-starter-graphql": "Spring GraphQL", "spring-boot-starter-actuator": "Spring Boot Actuator",
    "springdoc-openapi-starter-webmvc-ui": "springdoc (Swagger UI)", "springfox-swagger-ui": "Springfox (Swagger UI)",
    "quarkus-resteasy": "Quarkus", "micronaut-http-server": "Micronaut",
    # php
    "laravel/framework": "Laravel", "symfony/framework-bundle": "Symfony", "slim/slim": "Slim",
    # go
    "github.com/gin-gonic/gin": "Gin", "github.com/labstack/echo": "Echo", "github.com/go-chi/chi": "chi",
    "github.com/gofiber/fiber": "Fiber",
    # ruby
    "rails": "Rails", "sinatra": "Sinatra",
}
SECURITY_LIBS = {
    "rate_limit": {"express-rate-limit", "rate-limiter-flexible", "@nestjs/throttler", "express-slow-down",
                   "@fastify/rate-limit", "koa-ratelimit", "hono-rate-limiter", "@upstash/ratelimit", "flask-limiter",
                   "slowapi", "django-ratelimit", "bucket4j-core",
                   "resilience4j-ratelimiter", "bucket4j-spring-boot-starter", "symfony/rate-limiter", "rack-attack"},
    "headers": {"helmet", "@fastify/helmet", "koa-helmet", "flask-talisman", "django-csp", "secure",
                "spring-boot-starter-security", "nelmio/security-bundle", "secure_headers"},
    "csrf": {"csurf", "csrf-csrf", "lusca", "@fastify/csrf-protection", "tiny-csrf", "flask-wtf", "flask-seasurf",
             "spring-boot-starter-security"},
    "validation": {"zod", "joi", "yup", "ajv", "class-validator", "express-validator", "valibot", "pydantic",
                   "marshmallow", "cerberus", "spring-boot-starter-validation", "hibernate-validator"},
    "auth": {"passport", "next-auth", "@auth/core", "@clerk/nextjs", "@clerk/express", "jsonwebtoken", "jose",
             "express-jwt", "express-session", "cookie-session", "iron-session", "lucia", "@supabase/supabase-js",
             "flask-login", "flask-jwt-extended", "django-allauth", "djangorestframework-simplejwt", "authlib",
             "spring-boot-starter-security", "spring-boot-starter-oauth2-resource-server", "laravel/sanctum",
             "laravel/passport", "tymon/jwt-auth", "devise"},
    "graphql_limits": {"graphql-depth-limit", "graphql-validation-complexity", "graphql-query-complexity",
                       "@escape.tech/graphql-armor", "graphql-cost-analysis"},
}
SESSION_LIBS = {"express-session", "cookie-session", "iron-session", "flask-login"}
# Frameworks with CSRF and security headers on by default, so a missing library isn't a gap.
BUILTIN_CSRF = {"Django", "Laravel", "Rails", "Symfony"}
BUILTIN_HEADERS = {"Django", "Rails"}

METHODS = r"(get|post|put|patch|delete|all|options|head)"
JS_ROUTE = re.compile(r"\b(?:app|router|r|api|server|routes|fastify|hono|v\d)\s*\.\s*" + METHODS +
                      r"\s*\(\s*[\"'`]([^\"'`]+)[\"'`]\s*(,(.*))?", re.I)
JS_USE = re.compile(r"\b(?:app|router|r|api|server)\s*\.\s*use\s*\(\s*([\"'`][^\"'`]*[\"'`]\s*,\s*)?([\w.$]+)")
NEST_CTRL = re.compile(r"@Controller\s*\(\s*[\"'`]?([^\"'`)]*)")
NEST_ROUTE = re.compile(r"@(Get|Post|Put|Patch|Delete|All)\s*\(\s*[\"'`]?([^\"'`)]*)")
PY_ROUTE = re.compile(r"@\s*([\w.]+)\.(route|get|post|put|patch|delete|api_route)\s*\(\s*[\"']([^\"']+)[\"']"
                      r"(?:[^)]*methods\s*=\s*\[([^\]]*)\])?")
DJ_ROUTE = re.compile(r"\b(?:re_)?path\s*\(\s*r?[\"']([^\"']*)[\"']\s*,\s*([\w.]+)")
SPRING_BASE = re.compile(r"@RequestMapping\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?\{?\s*\"([^\"]*)\"")
SPRING_ROUTE = re.compile(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\s*(\(\s*(?:value\s*=\s*|path\s*=\s*)?\{?\s*"
                          r"\"([^\"]*)\")?")
LARAVEL_ROUTE = re.compile(r"Route::(get|post|put|patch|delete|any|match|resource|apiResource)\s*\(\s*"
                           r"(?:\[[^\]]*\]\s*,\s*)?[\"']([^\"']+)[\"'](.*)", re.I)
GO_ROUTE = re.compile(r"\.\s*(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|Handle|HandleFunc|Method)\s*\(\s*"
                      r"(?:\"(GET|POST|PUT|PATCH|DELETE)\"\s*,\s*)?\"((?:GET |POST |PUT |PATCH |DELETE )?/[^\"]*)\"")
NEXT_HANDLER = re.compile(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b")
NEXT_ACTION = re.compile(r"export\s+(?:async\s+)?(?:function\s+(\w+)|const\s+(\w+)\s*=\s*async)")
NEXT_MATCHER = re.compile(r"matcher\s*:\s*(\[[^\]]*\]|[\"'][^\"']*[\"'])", re.S)
AUTH_HINT = re.compile(r"\b(auth\w*|\w*Auth\w*|authenticate\w*|login_required|jwt_required|requireLogin|requireUser|"
                       r"requireAdmin|isAuthenticated|ensureLoggedIn|ensureAuth\w*|protect\w*|verifyToken|verifyJwt|"
                       r"passport\.authenticate|guard\w*|UseGuards|PreAuthorize|Secured|RolesAllowed|"
                       r"permission_classes|IsAuthenticated|Depends\s*\(\s*\w*(user|auth|token)\w*|session|"
                       r"middleware\s*\(\s*\[?[\"']auth|can:|role\w*|isAdmin|admin_required|staff_member_required)",
                       re.I)
PUBLIC_HINT = re.compile(r"\b(AllowAny|permitAll|Public\(\)|@Public|anonymous|skipAuth|no_auth)\b", re.I)
# Any path parameter is an object reference worth an ownership check: :id, {username}, <int:pk>, [slug], $1
# Multi-tenant signals: a tenant key on models, queries or routes. In a B2B app, a check on the user's own ID
# isn't enough; shared org resources (invoices, projects, exports, webhooks) must also be scoped to the tenant.
TENANT_KEY = re.compile(r"\b(tenant_?id|tenantId|org_?id|orgId|organization_?id|organizationId|workspace_?id|"
                        r"workspaceId|account_?id|accountId|team_?id|teamId|company_?id|companyId)\b")
TENANT_PATH = re.compile(r"[:{<\[](\w+:)?(tenant|org|organization|workspace|account|team|company)_?(id|Id|ID)?\b"
                         r"|/(tenants|orgs|organizations|workspaces|teams|accounts|companies)/", re.I)
ID_PARAM = re.compile(r"/:\w+|\{[^}/]+\}|<(\w+:)?\w+>|\[\.{0,3}\w+\]|\(\?P<\w+>")
SENSITIVE_PATH = re.compile(r"login|signin|sign-in|logon|token|otp|mfa|2fa|totp|reset|forgot|verify|register|signup|"
                            r"sign-up|password|passwd|invite|coupon|redeem|promo|voucher|gift|checkout|payment|pay\b|"
                            r"transfer|withdraw|refund|wallet|balance|order", re.I)
# Routes where two requests at once can both pass a check before either writes (double spend, coupon reuse,
# over-withdrawal, vote stuffing): the agent checks these for a transaction, lock or atomic update.
RACE_PATH = re.compile(r"coupon|redeem|promo|voucher|gift|checkout|payment|pay\b|purchase|buy|transfer|withdraw|refund|"
                       r"wallet|balance|credit|points|reward|order|vote|like|invite|quota|limit|claim|apply", re.I)
WEBHOOK_PATH = re.compile(r"webhook|/hooks?/|callback|/events?\b|stripe|github|slack|twilio|paypal", re.I)
SIGNATURE_CHECK = re.compile(r"constructEvent|verifySignature|verify_signature|validateRequest|timingSafeEqual|"
                             r"compare_digest|hash_equals|hmac|X-Hub-Signature|Stripe-Signature|"
                             r"X-Slack-Signature|svix|webhooks\.verify|isEqual", re.I)
DEBUG_PATH = re.compile(r"(^|/)(_?debug|actuator|metrics|internal|_?admin|test|dev|graphiql|console|env|heapdump|"
                        r"phpinfo|server-status|pprof|swagger|api-docs|openapi)(/|$|\.|\{)", re.I)
DOC_FILES = re.compile(r"(^|/)[\w.-]*(openapi|swagger|api-docs?)[\w.-]*\.(ya?ml|json)$", re.I)


# ---------------------------------------------------------------- stack


MANIFESTS = re.compile(r"^(package\.json|requirements.*\.txt|constraints.*\.txt|Pipfile|pyproject\.toml|pom\.xml|"
                       r"build\.gradle(\.kts)?|composer\.json|go\.mod|Gemfile)$")
PEP508_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _py_name(n: str) -> str:
    return n.lower().replace("_", "-")


def _toml_deps(fn: str, text: str) -> set[str]:
    """Dependency names from pyproject.toml (PEP 621 and Poetry) or a Pipfile, parsed as TOML rather than
    scraped, so keys like name, version or readme aren't mistaken for packages."""
    import tomllib
    d = tomllib.loads(text)
    names: set[str] = set()
    if fn == "Pipfile":
        for k in ("packages", "dev-packages"):
            names |= set((d.get(k) or {}).keys())
    else:
        proj = d.get("project") or {}
        specs = list(proj.get("dependencies") or [])
        for group in (proj.get("optional-dependencies") or {}).values():
            specs += list(group or [])
        for group in (d.get("dependency-groups") or {}).values():
            specs += [x for x in (group or []) if isinstance(x, str)]
        names |= {m.group(1) for m in map(PEP508_NAME.match, specs) if m}
        poetry = (d.get("tool") or {}).get("poetry") or {}
        names |= set((poetry.get("dependencies") or {}).keys()) | set((poetry.get("dev-dependencies") or {}).keys())
        for g in (poetry.get("group") or {}).values():
            names |= set(((g or {}).get("dependencies") or {}).keys())
        names.discard("python")
    return {_py_name(n) for n in names}


def _manifest_deps(p: Path) -> set[str]:
    fn, text = p.name, p.read_text(errors="ignore")
    if fn in ("package.json", "composer.json"):
        d = json.loads(text)
        keys = ("dependencies", "devDependencies", "peerDependencies") if fn == "package.json" else \
            ("require", "require-dev")
        return {n for k in keys for n in (d.get(k) or {})}
    if fn in ("Pipfile", "pyproject.toml"):
        return _toml_deps(fn, text)
    if fn.endswith(".txt"):
        return {_py_name(m.group(1)) for m in
                re.finditer(r"(?m)^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*([=<>~!;,]|$)", text)}
    if fn == "pom.xml":
        return set(re.findall(r"<artifactId>\s*([\w.-]+)\s*</artifactId>", text))
    if fn.startswith("build.gradle"):
        return {m.group(1) for m in re.finditer(r"[\"'][\w.-]+:([\w.-]+)(:[^\"']*)?[\"']", text)}
    if fn == "go.mod":
        return {m.group(1) for m in re.finditer(r"(?m)^\s*(?:require\s+)?([\w.-]+\.[a-z]+/[\w./-]+?)(/v\d+)?\s+v\d", text)}
    if fn == "Gemfile":
        return set(re.findall(r"(?m)^\s*gem\s+[\"']([\w-]+)[\"']", text))
    return set()


def _deps_by_manifest(root: Path) -> dict[str, set[str]]:
    """manifest path (relative) -> dependency names in it."""
    out: dict[str, set[str]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in S.SKIP_DIRS)
        rel = Path(dirpath).relative_to(root)
        for fn in sorted(filenames):
            if MANIFESTS.match(fn):
                try:
                    out[str(rel / fn)] = _manifest_deps(Path(dirpath) / fn)
                except (OSError, ValueError):
                    continue
    return out


def _deps(root: Path, by_manifest: dict[str, set[str]] | None = None) -> dict[str, str]:
    """dependency name -> first manifest it came from."""
    out: dict[str, str] = {}
    for where, names in (by_manifest if by_manifest is not None else _deps_by_manifest(root)).items():
        for n in sorted(names):
            out.setdefault(n, where)
    return out


def _svc_dir(manifest: str) -> str:
    d = str(Path(manifest).parent)
    return "" if d == "." else d


def _under(path: str, d: str) -> bool:
    return d == "" or path == d or path.startswith(d + "/")


def services(by_manifest: dict[str, set[str]]) -> list[dict]:
    """One entry per directory holding a manifest. A service's dependencies are its own plus its ancestors'
    (a monorepo root's shared packages), but never a sibling's: one service with helmet doesn't cover another."""
    dirs = sorted({_svc_dir(m) for m in by_manifest}) or [""]
    out = []
    for d in dirs:
        deps = set().union(*[n for m, n in by_manifest.items() if _under(d, _svc_dir(m))] or [set()])
        out.append({"dir": d, "frameworks": sorted({FRAMEWORKS[x] for x in deps if x in FRAMEWORKS}),
                    "security_libs": {c: sorted(x for x in deps if x in names) for c, names in SECURITY_LIBS.items()},
                    "sessions": sorted(x for x in deps if x in SESSION_LIBS)})
    return out


def service_of(path: str, svcs: list[dict]) -> dict | None:
    """The deepest service directory containing path."""
    best = None
    for sv in svcs:
        if _under(path, sv["dir"]) and (best is None or len(sv["dir"]) > len(best["dir"])):
            best = sv
    return best


def _imported(lib: str, code_by_lang: dict[str, str]) -> bool | None:
    """Whether a JS or Python security library is imported in non-comment code. None when we can't tell
    (Java, PHP and Go libraries are wired by configuration or annotations)."""
    js, py = code_by_lang.get("js", ""), code_by_lang.get("py", "")
    if lib.startswith(("spring-", "bucket4j", "resilience4j", "hibernate-", "laravel/", "symfony/", "nelmio/")) or \
            lib in ("secure_headers", "rack-attack", "devise"):
        return None
    if js and re.search(r"require\s*\(\s*[\"']" + re.escape(lib) + r"[\"'/]|from\s+[\"']" + re.escape(lib) + r"[\"'/]"
                        r"|import\s+[\"']" + re.escape(lib), js):
        return True
    mod = lib.replace("-", "_").lower()
    if py and re.search(r"(^|\n)\s*(import|from)\s+" + re.escape(mod) + r"\b", py, re.I):
        return True
    if not js and not py:
        return None
    return False


def stack(root: Path, code_by_lang: dict[str, str] | None = None) -> dict:
    by_manifest = _deps_by_manifest(root)
    deps = _deps(root, by_manifest)
    frameworks = sorted({FRAMEWORKS[d] for d in deps if d in FRAMEWORKS})
    libs, unused = {}, []
    for cat, names in SECURITY_LIBS.items():
        found = sorted(d for d in deps if d in names)
        used = []
        for d in found:
            if cat in ("rate_limit", "headers", "csrf") and code_by_lang is not None and \
                    _imported(d, code_by_lang) is False:
                unused.append({"lib": d, "category": cat, "manifest": deps[d]})
            else:
                used.append(d)
        libs[cat] = used
    st_notes = []
    if "djangorestframework" in deps:
        st_notes.append("Django REST framework has throttling classes; confirm DEFAULT_THROTTLE_CLASSES is set")
    return {"frameworks": frameworks, "security_libs": libs, "dependencies": len(deps),
            "sessions": sorted(d for d in deps if d in SESSION_LIBS), "notes": st_notes, "declared_not_imported": unused,
            "services": services(by_manifest)}


# ---------------------------------------------------------------- routes


def _route(method, path, rel, line, hint_text, kind):
    m = method.upper()
    auth = "hint" if AUTH_HINT.search(hint_text or "") else ("public-hint" if PUBLIC_HINT.search(hint_text or "")
                                                             else "none-visible")
    return {"method": m, "path": path, "where": f"{rel}:{line}", "kind": kind, "auth": auth,
            "takes_id": bool(ID_PARAM.search(path)), "state_changing": m in ("POST", "PUT", "PATCH", "DELETE", "ALL",
                                                                             "ACTION", "ANY", "MATCH", "RESOURCE",
                                                                             "MUTATION"),
            "sensitive": bool(SENSITIVE_PATH.search(path)), "webhook": bool(WEBHOOK_PATH.search(path)),
            "tenant_path": bool(TENANT_PATH.search(path)),
            "race_prone": bool(RACE_PATH.search(path)) and m in ("POST", "PUT", "PATCH", "DELETE", "ACTION", "ANY",
                                                                   "MUTATION")}


def _next_path(rel: str) -> str | None:
    parts = rel.replace("\\", "/").split("/")
    for base in ("app", "pages"):
        if base in parts:
            i = parts.index(base)
            segs = [p for p in parts[i + 1:-1] if not (p.startswith("(") and p.endswith(")"))]
            if base == "pages" and (not segs or segs[0] != "api"):
                return None
            return "/" + "/".join(segs + ([] if base == "app" else [Path(parts[-1]).stem]))
    return None


def routes_in(rel: str, text: str, lang: str) -> list[dict]:
    code = S.code_lines(text, lang)
    out = []
    file_auth = ""  # router.use(auth) earlier in the file applies to the routes after it
    ctrl = ""
    spring_base = ""
    name = Path(rel).name
    if lang == "js":
        if re.match(r"route\.(ts|js|mjs|tsx)$", name):
            p = _next_path(rel)
            for i, line in enumerate(code, 1):
                m = NEXT_HANDLER.search(line)
                if m and p:
                    out.append(_route(m.group(1), p, rel, i, "\n".join(code), "next-route"))
        elif "/pages/api/" in "/" + rel.replace("\\", "/"):
            p = _next_path(rel)
            if p:
                out.append(_route("ALL", p, rel, 1, "\n".join(code), "next-api"))
        if any(re.match(r"^\s*[\"']use server[\"']", line) for line in code[:5]):
            body = "\n".join(code)
            for i, line in enumerate(code, 1):
                m = NEXT_ACTION.search(line)
                if m:
                    out.append(_route("ACTION", f"server action {m.group(1) or m.group(2)}", rel, i, body, "server-action"))
    for i, line in enumerate(code, 1):
        if lang == "js":
            u = JS_USE.search(line)
            if u and AUTH_HINT.search(u.group(2)) and not u.group(1):
                file_auth = u.group(2)
            m = JS_ROUTE.search(line)
            if m:
                out.append(_route(m.group(1), m.group(2), rel, i, (m.group(4) or "") + " " + file_auth, "express"))
            c = NEST_CTRL.search(line)
            if c:
                ctrl = "/" + c.group(1).strip("/")
            n = NEST_ROUTE.search(line)
            if n:
                ctx = " ".join(code[max(0, i - 6):i]) + " " + " ".join(code[:40])
                out.append(_route(n.group(1), (ctrl + "/" + n.group(2).strip("/")).rstrip("/") or "/", rel, i, ctx,
                                  "nestjs"))
        elif lang == "py":
            m = PY_ROUTE.search(line)
            if m:
                methods = re.findall(r"[A-Z]+", m.group(4) or "") or ([m.group(2).upper()] if m.group(2) not in
                                                                       ("route", "api_route") else ["GET"])
                ctx = " ".join(code[max(0, i - 4):i + 4])
                for meth in methods:
                    out.append(_route(meth, m.group(3), rel, i, ctx, "flask/fastapi"))
            if name == "urls.py":
                d = DJ_ROUTE.search(line)
                if d:
                    out.append(_route("ANY", "/" + d.group(1).lstrip("^").rstrip("$"), rel, i, line, "django"))
        elif lang == "java":
            b = SPRING_BASE.search(line)
            if b and not SPRING_ROUTE.search(line.replace("@RequestMapping", "@X")):
                spring_base = "/" + b.group(1).strip("/")
            m = SPRING_ROUTE.search(line)
            if m and not (m.group(1) == "Request" and b):
                ctx = " ".join(code[max(0, i - 5):i + 1]) + " " + " ".join(code[:30])
                meth = m.group(1) if m.group(1) != "Request" else "ANY"
                out.append(_route(meth, (spring_base + "/" + (m.group(3) or "").strip("/")).rstrip("/") or "/", rel,
                                  i, ctx, "spring"))
        elif lang == "php":
            m = LARAVEL_ROUTE.search(line)
            if m:
                out.append(_route(m.group(1), "/" + m.group(2).lstrip("/"), rel, i, m.group(3), "laravel"))
    if lang == "go":
        for i, line in enumerate(code, 1):
            m = GO_ROUTE.search(line)
            if m:
                meth = m.group(2) or (m.group(1).upper() if m.group(1).upper() in ("GET", "POST", "PUT", "PATCH",
                                                                                     "DELETE") else "ANY")
                path = m.group(3)
                if " " in path:
                    meth, path = path.split(" ", 1)
                out.append(_route(meth, path, rel, i, line, "go"))
    out += graphql_fields(rel, code, lang)
    return out


# At the start of a line only: NestJS's REST @Query() parameter decorator sits inline in a signature, and Spring
# Data's @Query("SELECT ...") is a JPA annotation, so bare @Query/@Mutation count only in JS/TS GraphQL files.
GQL_DECORATOR = re.compile(r"^\s*@(Query|Mutation|QueryMapping|MutationMapping|strawberry\.mutation|strawberry\.field|"
                           r"(?:mutation|query)\.field)\b(?:\s*\(\s*[\"'](\w+)[\"']\s*\))?")
GQL_METHOD = re.compile(r"^\s*(?:public\s+|private\s+|protected\s+)?(?:async\s+)?(?:def\s+)?(?:[\w<>\[\],]+\s+)?(\w+)\s*\(")
GQL_GO = re.compile(r"^func\s*\(\s*\w+\s+\*(mutation|query)Resolver\s*\)\s*(\w+)\s*\(")
GQL_ID_ARG = re.compile(r"\b\w*[iI][dD]\b\s*[:,)=]|ID!?|args\.\w*[iI]d\b")


def graphql_fields(rel: str, code: list[str], lang: str) -> list[dict]:
    """GraphQL queries and mutations, as routes `QUERY graphql:Query.field` / `MUTATION graphql:Mutation.field`
    so they enter the authorization matrix like REST routes: resolver maps (Apollo, Yoga, Mercurius), decorators
    (NestJS, TypeGraphQL, Spring, Strawberry, Ariadne), graphene resolve_ methods and gqlgen resolvers."""
    out = []

    def add(kind, field, i, ctx):
        meth = "MUTATION" if kind.lower().startswith("mutation") else "QUERY"
        r = _route(meth, f"graphql:{'Mutation' if meth == 'MUTATION' else 'Query'}.{field}", rel, i, ctx, "graphql")
        r["takes_id"] = bool(GQL_ID_ARG.search(ctx))
        out.append(r)
    if lang == "go":
        for i, line in enumerate(code, 1):
            m = GQL_GO.match(line)
            if m:
                add(m.group(1), m.group(2), i, line)
        return out
    block, depth = None, 0
    gql_py = lang == "py" and "graphene" in "\n".join(code)
    gql_js = lang == "js" and bool(re.search(r"@nestjs/graphql|type-graphql|graphql", "\n".join(code[:60])))
    for i, line in enumerate(code, 1):
        if lang == "js":
            m = re.search(r"\b(Query|Mutation)\s*:\s*\{", line)
            if m and block is None:
                block, depth = m.group(1), line.count("{") - line.count("}")
                continue
            if block:
                if depth == 1:
                    f = re.match(r"^\s*(?:async\s+)?(\w+)\s*(?::\s*(?:async\s*)?(?:\(|function)|\()", line)
                    if f:
                        add(block, f.group(1), i, line)
                depth += line.count("{") - line.count("}")
                if depth <= 0:
                    block = None
        m = GQL_DECORATOR.search(line)
        if m and m.group(1) in ("Query", "Mutation") and not (lang == "js" and gql_js):
            m = None
        if m:
            kind = "Mutation" if "utation" in m.group(1) else "Query"
            if m.group(2):  # ariadne: the field name is in the decorator
                add(kind, m.group(2), i, " ".join(code[i - 1:i + 2]))
                continue
            for k in range(i, min(len(code), i + 4)):
                f = GQL_METHOD.match(code[k])
                if f and not code[k].lstrip().startswith("@"):
                    add(kind, f.group(1), k + 1, code[k])
                    break
        if lang == "py" and gql_py:
            m = re.match(r"^\s*def\s+resolve_(\w+)\s*\(", line)
            if m:
                add("Query", m.group(1), i, line)
            m = re.match(r"^\s*class\s+(\w+)\s*\(\s*graphene\.Mutation\s*\)", line)
            if m:
                add("Mutation", m.group(1), i, line)
    return out


# ---------------------------------------------------------------- OpenAPI specs (connexion, FastAPI exports, gateways)

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def _yaml_paths(text: str) -> tuple[list[tuple[str, str, int, bool | None]], bool]:
    """A small line-based reader for the `paths:` block of an OpenAPI YAML file: (method, path, line, has
    security) per operation, and whether a top-level `security:` applies by default. No YAML library needed."""
    out, global_sec = [], False
    lines = text.split("\n")
    in_paths, path, path_ind, op, op_ind = False, None, None, None, None
    for i, raw in enumerate(lines, 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        ind = len(raw) - len(raw.lstrip())
        key = raw.strip().split(":", 1)[0].strip().strip("'\"")
        if ind == 0:
            in_paths = key == "paths"
            if key == "security" and not raw.strip().endswith("[]"):
                global_sec = True
            path = op = None
            continue
        if not in_paths:
            continue
        if path_ind is None or ind <= path_ind:
            if key.startswith("/"):
                path, path_ind, op = key, ind, None
            continue
        if path and key.lower() in HTTP_METHODS and (op_ind is None or ind <= op_ind or op is None):
            op, op_ind = [key.upper(), path, i, None], ind
            out.append(op)
            continue
        if op and key == "security" and ind > op_ind:
            op[3] = not raw.strip().endswith("[]")
    return [tuple(o) for o in out], global_sec


def openapi_routes(root: Path) -> list[dict]:
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in S.SKIP_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            rel = str(p.relative_to(root))
            if not DOC_FILES.search(rel):
                continue
            try:
                text = p.read_text(errors="ignore")
            except OSError:
                continue
            ops, global_sec = [], False
            if fn.endswith(".json"):
                try:
                    d = json.loads(text)
                except ValueError:
                    continue
                global_sec = bool(d.get("security"))
                for path, item in (d.get("paths") or {}).items():
                    for m, opd in (item or {}).items():
                        if m in HTTP_METHODS and isinstance(opd, dict):
                            ops.append((m.upper(), path, 1, (bool(opd["security"]) if "security" in opd else None)))
            else:
                ops, global_sec = _yaml_paths(text)
            for method, path, line, sec in ops:
                secured = global_sec if sec is None else sec
                r = _route(method, path, rel, line, "spec-security" if secured else "", "openapi")
                r["auth"] = "spec: security required" if secured else "spec: none"
                out.append(r)
    return out


# ---------------------------------------------------------------- recon and gaps


def recon(root: Path) -> tuple[list[dict], dict]:
    items, ctx = [], {"next_matchers": [], "graphql_files": []}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in S.SKIP_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            rel = str(p.relative_to(root))
            if DOC_FILES.search(rel):
                items.append({"kind": "api-docs", "where": rel, "detail": "an OpenAPI/Swagger spec in the repo; "
                              "check whether it, or a docs UI, is served in production"})
            elif fn.endswith(".js.map") or fn.endswith(".css.map"):
                items.append({"kind": "source-map", "where": rel, "detail": "a source map committed to the repo; "
                              "if it's deployed, the original source is public"})
            elif S.lang_for(p) == "cfg" and fn.startswith(".env"):
                items.append({"kind": "env-file", "where": rel, "detail": "a .env file committed to the repo; treat "
                              "its secrets as leaked (values aren't printed)"})
            elif re.match(r"middleware\.(ts|js)$", fn) and not rel.startswith("node_modules"):
                try:
                    m = NEXT_MATCHER.search(p.read_text(errors="ignore"))
                except OSError:
                    m = None
                ctx["next_matchers"].append({"where": rel, "matcher": re.sub(r"\s+", " ", m.group(1))[:300] if m
                                             else "(none: runs on every path)"})
            elif fn.endswith((".graphql", ".gql")):
                ctx["graphql_files"].append(rel)
    return items, ctx


def gaps(st: dict, routes: list[dict], rule_findings: list[dict], files_text: dict[str, str]) -> list[dict]:
    out = []
    for u in st.get("declared_not_imported", []):
        out.append({"gap": "security-library-not-used", "severity": "medium",
                    "detail": f"{u['lib']} ({u['category'].replace('_', ' ')}) is in {u['manifest']} but never imported "
                              "outside comments; the protection it suggests isn't active", "cookbook": "misconfig"})
    unused = {u["lib"] for u in st.get("declared_not_imported", [])}
    svcs = st.get("services") or [{"dir": "", "frameworks": st["frameworks"], "security_libs": st["security_libs"],
                                   "sessions": st["sessions"]}]
    multi = len(svcs) > 1
    by_svc: dict[str, list[dict]] = {}
    for r in routes:
        sv = service_of(r["where"].rsplit(":", 1)[0], svcs)
        by_svc.setdefault(sv["dir"] if sv else "", []).append(r)
    # Checked per service (each directory with a manifest), so a rate limiter in one service doesn't hide its
    # absence in another. In a single-service repo this is the whole repo.
    for sv in svcs:
        libs = {c: [x for x in v if x not in unused] for c, v in sv["security_libs"].items()}
        fw = set(sv["frameworks"])
        where = f" in {sv['dir'] or 'the repo root'}" if multi else ""
        sensitive = [r for r in by_svc.get(sv["dir"], []) if r["sensitive"]]
        if sensitive and not libs["rate_limit"] and not (fw & {"Laravel"}):
            out.append({"gap": "no-rate-limit", "severity": "high", "service": sv["dir"],
                        "detail": f"{len(sensitive)} login, reset, OTP or payment-type routes{where} and no rate-limit "
                                  f"library in {'its' if multi else 'the'} manifests (e.g. {sensitive[0]['method']} "
                                  f"{sensitive[0]['path']} at {sensitive[0]['where']}); automated attackers "
                                  "brute-force and race these in parallel. A gateway or WAF limit may exist outside "
                                  "the repo: confirm.", "cookbook": "auth-flows"})
        if sv["sessions"] and not libs["csrf"] and not (fw & BUILTIN_CSRF):
            out.append({"gap": "no-csrf-library", "severity": "medium", "service": sv["dir"],
                        "detail": f"cookie sessions ({', '.join(sv['sessions'])}){where} and no CSRF library; confirm "
                                  "SameSite cookies plus an Origin check, or add CSRF tokens",
                        "cookbook": "access-control"})
        web_fw = fw & {"Express", "Koa", "Fastify", "Hono", "NestJS", "Flask", "FastAPI", "Starlette", "Spring Boot"}
        if web_fw and not libs["headers"] and not (fw & BUILTIN_HEADERS):
            out.append({"gap": "no-security-headers-library", "severity": "low", "service": sv["dir"],
                        "detail": f"{', '.join(sorted(web_fw))}{where} with no security-headers library (helmet, "
                                  "flask-talisman); confirm CSP, HSTS, nosniff and frame-ancestors are set somewhere "
                                  "(proxy or CDN)", "cookbook": "misconfig"})
    libs = st["security_libs"]
    for r in routes:
        if r["webhook"] and r["state_changing"]:
            f = r["where"].rsplit(":", 1)[0]
            if not SIGNATURE_CHECK.search(files_text.get(f, "")):
                out.append({"gap": "webhook-unverified", "severity": "high",
                            "detail": f"{r['method']} {r['path']} at {r['where']} looks like a webhook and its file has "
                                      "no visible signature check; an unverified webhook is a public API that changes "
                                      "state", "cookbook": "auth-flows"})
    gql = [f for f in rule_findings if f["rule"] == "graphql-no-depth-limit"]
    if gql:
        sv = service_of(gql[0]["file"], svcs)
        libs = sv["security_libs"] if sv else libs
    if gql and not libs["graphql_limits"]:
        out.append({"gap": "graphql-no-limits", "severity": "medium",
                    "detail": f"GraphQL server at {gql[0]['file']}:{gql[0]['line']} with no depth or cost limit "
                              "library in the manifests", "cookbook": "graphql"})
    return out


def rank_files(routes: list[dict], cap: int) -> list[dict]:
    by: dict[str, list[dict]] = {}
    for r in routes:
        by.setdefault(r["where"].rsplit(":", 1)[0], []).append(r)
    scored = []
    for f, rs in by.items():
        score = sum(1 + 2 * r["state_changing"] + 2 * r["takes_id"] + r["sensitive"] + (r["auth"] == "none-visible")
                    + r.get("race_prone", False) for r in rs)
        scored.append({"file": f, "score": score, "routes": len(rs),
                       "state_changing": sum(r["state_changing"] for r in rs),
                       "takes_id": sum(r["takes_id"] for r in rs),
                       "race_prone": sum(r.get("race_prone", False) for r in rs)})
    scored.sort(key=lambda x: (-x["score"], x["file"]))
    return scored[:cap]


SURFACE_RULES = {"exposed-debug-surface", "client-exposed-secret", "graphql-no-depth-limit"}


def multi_tenant(hits: dict[str, list[str]], routes: list[dict]) -> dict | None:
    """Whether the code looks multi-tenant: a tenant key used in at least 3 places, or a route path carrying one.
    The agent then fills in tenant_scope for every route that loads shared objects (cookbook/triage.md)."""
    n = sum(len(v) for v in hits.values())
    tenant_routes = [r for r in routes if r.get("tenant_path")]
    if n < 3 and not tenant_routes:
        return None
    keys = sorted(hits, key=lambda k: -len(hits[k]))
    return {"keys": keys[:6], "uses": n, "evidence": [w for k in keys[:3] for w in hits[k][:2]],
            "tenant_routes": len(tenant_routes)}


def _matcher_rx(pattern: str) -> re.Pattern | None:
    """A Next.js matcher entry as a regex: /dashboard/:path* matches /dashboard and below, :id one segment."""
    pat = pattern.strip().strip("'\"")
    if not pat.startswith("/"):
        return None
    if re.search(r"[()\\]", pat):  # a raw regex matcher (negative lookahead etc.): too varied to model safely
        return None
    rx = re.escape(pat)
    rx = re.sub(r"/:\w+\\\*", r"(/.*)?", rx)
    rx = re.sub(r"/:\w+\\\+", r"/.+", rx)
    rx = re.sub(r":\w+", r"[^/]+", rx)
    return re.compile("^" + rx + "/?$")


def outside_middleware(routes: list[dict], matchers: list[dict]) -> list[dict]:
    """Next.js routes the middleware never runs on (its matcher doesn't cover them) and that show no auth check
    of their own. Middleware is often where the whole app's login check lives, so these are public."""
    out = []
    for mw in matchers:
        entries = re.findall(r"[\"']([^\"']+)[\"']", mw["matcher"])
        if not entries:
            continue  # no matcher: the middleware runs on every path
        rxs = [_matcher_rx(e) for e in entries]
        if any(x is None for x in rxs):
            continue  # can't model one of the entries; don't guess
        for r in routes:
            if r["kind"] not in ("next-route", "next-api") or r["auth"] != "none-visible":
                continue
            if not any(x.match(r["path"]) for x in rxs):
                out.append({"kind": "outside-middleware", "where": r["where"],
                            "detail": f"{r['method']} {r['path']} isn't covered by the middleware matcher in "
                                      f"{mw['where']} ({', '.join(entries[:4])}) and has no visible auth check of its "
                                      "own; if the middleware is the login check, this route is public"})
    return out


def survey(repo: str, cap: int = 20, scan_findings: list[dict] | None = None) -> dict:
    """`scan_findings`: SCAN output to reuse. Without it, only the few rules the survey needs are run."""
    root = Path(repo).resolve()
    routes, texts, code_by_lang, tenant_hits = [], {}, {"js": [], "py": []}, {}
    for path, rel in S.iter_files([str(root)]):
        lang = S.lang_for(path)
        if lang not in ("js", "py", "java", "php", "go"):
            continue
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        texts[rel] = text
        if lang in ("js", "py", "java", "php", "go"):
            for i, line in enumerate(S.code_lines(text, lang), 1):
                m = TENANT_KEY.search(line)
                if m:
                    tenant_hits.setdefault(m.group(1), []).append(f"{rel}:{i}")
        routes += routes_in(rel, text, lang)
        if lang in code_by_lang:
            code_by_lang[lang].append("\n".join(S.code_lines(text, lang)))
    routes += openapi_routes(root)
    st = stack(root, {k: "\n".join(v) for k, v in code_by_lang.items()})
    if scan_findings is None:
        findings, _ = S.scan([str(root)], rule_ids=SURFACE_RULES)
    else:
        findings = [f for f in scan_findings if f.get("rule") in SURFACE_RULES]
    items, ctx = recon(root)
    items += outside_middleware(routes, ctx["next_matchers"])
    for r in routes:
        if DEBUG_PATH.search(r["path"]) and r["auth"] in ("none-visible", "spec: none"):
            items.append({"kind": "debug-route", "where": r["where"], "detail": f"{r['method']} {r['path']} looks like a "
                          "debug, admin or internal route with no visible auth; check it's unreachable from outside"})
    items += [{"kind": f["rule"], "where": f"{f['file']}:{f['line']}", "detail": f["message"]}
              for f in findings if f["rule"] in ("exposed-debug-surface", "client-exposed-secret")]
    st["multi_tenant"] = multi_tenant(tenant_hits, routes)
    return {"repo": str(root), "version": S.VERSION, "stack": st, "routes": routes,
            "route_files": rank_files(routes, cap), "recon": items, "next_middleware": ctx["next_matchers"],
            "graphql_files": ctx["graphql_files"],
            "gaps": gaps(st, routes, findings, texts),
            "limits": "Pattern-based: dynamic or generated routes are missed, and the auth column is a hint from "
                      "nearby code, not proof. The agent confirms each row (cookbook/triage.md)."}


def to_md(s: dict) -> str:
    st = s["stack"]
    L = ["# Attack surface", "", f"Repo `{Path(s['repo']).name}`, web-app-hardening {s['version']}. {s['limits']}", "",
         "## Stack", "", f"- Frameworks: {', '.join(st['frameworks']) or 'none recognized'}"]
    for cat, names in st["security_libs"].items():
        L.append(f"- {cat.replace('_', ' ')}: {', '.join(names) or '**none found**'}")
    for u in st.get("declared_not_imported", []):
        L.append(f"- declared but never imported: {u['lib']} ({u['category'].replace('_', ' ')})")
    L += [f"- note: {n}" for n in st.get("notes", [])]
    mt = st.get("multi_tenant")
    if mt:
        L.append(f"- **multi-tenant:** {', '.join(mt['keys'])} used in {mt['uses']} places "
                 f"(e.g. {', '.join('`' + w + '`' for w in mt['evidence'][:3])}), {mt['tenant_routes']} routes carry a "
                 "tenant in the path. Fill in `tenant_scope` for every route that loads a shared object.")
    svcs = st.get("services") or []
    if len(svcs) > 1:
        L += ["", f"Services ({len(svcs)}; gaps are checked per service):", ""]
        for sv in svcs:
            got = sorted({x for v in sv["security_libs"].values() for x in v})
            L.append(f"- `{sv['dir'] or '.'}`: {', '.join(sv['frameworks']) or 'no framework recognized'}; "
                     f"security libraries: {', '.join(got) or 'none'}")
    L += ["", f"## Gaps ({len(s['gaps'])})", ""]
    L += [f"- **{g['severity']}** {g['gap']}: {g['detail']} (cookbook/{g['cookbook']}.md)" for g in s["gaps"]] or ["None found."]
    L += ["", f"## Recon surface ({len(s['recon'])})", ""]
    L += [f"- {r['kind']}: `{r['where']}`: {r['detail']}" for r in s["recon"]] or ["None found."]
    if s["next_middleware"]:
        L += ["", "Next.js middleware matchers (routes outside them get no middleware auth):", ""]
        L += [f"- `{m['where']}`: `{m['matcher']}`" for m in s["next_middleware"]]
    if s.get("graphql_files"):
        L += ["", "GraphQL schema files (include their queries and mutations in the authorization matrix):", ""]
        L += [f"- `{g}`" for g in s["graphql_files"][:50]]
    rs = s["routes"]
    L += ["", f"## Routes ({len(rs)}; {sum(r['state_changing'] for r in rs)} state-changing, "
              f"{sum(r['takes_id'] for r in rs)} take an ID, "
              f"{sum(r['auth'] in ('none-visible', 'spec: none') for r in rs)} with no visible auth)", "",
          "| Method | Path | Where | Auth (hint) | ID | Changes state | Race-prone |",
          "| --- | --- | --- | --- | --- | --- | --- |"]
    for r in sorted(rs, key=lambda r: (-r["state_changing"] - r["takes_id"], r["where"]))[:300]:
        L.append(f"| {r['method']} | `{r['path']}` | `{r['where']}` | {r['auth']} | {'yes' if r['takes_id'] else ''} | "
                 f"{'yes' if r['state_changing'] else ''} | {'yes' if r.get('race_prone') else ''} |")
    L += ["", "## Route files to review first (authorization matrix)", "",
          "| File | Score | Routes | State-changing | Take an ID | Race-prone |", "| --- | --- | --- | --- | --- | --- |"]
    L += [f"| `{f['file']}` | {f['score']} | {f['routes']} | {f['state_changing']} | {f['takes_id']} | "
          f"{f.get('race_prone', 0)} |"
          for f in s["route_files"]]
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--format", choices=["md", "json"], default="md")
    ap.add_argument("--out")
    ap.add_argument("--max-files", type=int, default=20, help="route files to rank for the authorization review")
    ap.add_argument("--scan", help="reuse this scan.py JSONL output instead of scanning again")
    a = ap.parse_args(argv)
    prior = None
    if a.scan:
        prior = [json.loads(x) for x in Path(a.scan).read_text().splitlines() if x.strip().startswith("{")]
    s = survey(a.repo, a.max_files, prior)
    text = to_md(s) if a.format == "md" else json.dumps(s, indent=2) + "\n"
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text)
        print(f"wrote {a.out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    print(f"info: {len(s['routes'])} routes, {len(s['gaps'])} gaps, {len(s['recon'])} recon items", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
