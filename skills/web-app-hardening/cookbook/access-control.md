# access-control (A01 Broken Access Control): open-redirect, csrf-disabled, server-action-no-auth, and IDOR

As of: 2026-12-24. Maps to CWE-601 (open redirect), CWE-352 (CSRF), CWE-639 (IDOR), CWE-862 (missing authorization). OWASP API Security 2023: API1 (object-level authorization), API5 (function-level authorization), API8 (CSRF as misconfiguration).

## open-redirect
A redirect target taken from the request lets an attacker send victims from your domain to theirs. Allowlist destinations or accept only relative paths:
```js
const target = allowed.has(req.query.next) ? req.query.next : '/';
res.redirect(target);
```

## csrf-disabled
State-changing requests need a CSRF token or `SameSite` cookies plus an Origin check. Do not disable the framework's protection; if an API uses bearer tokens in headers (not cookies), CSRF does not apply, and the finding can be accepted with that note.

## server-action-no-auth (Next.js)
Every exported function in a `"use server"` file is reachable as a POST from any browser, whether or not a page renders a form for it. Middleware matchers often miss the action's path. Check the session inside each action, and authorize against the object it changes:
```ts
'use server'
export async function deleteProject(id: string) {
  const session = await auth();                       // your auth helper
  if (!session) throw new Error('unauthorized');
  await db.project.delete({ where: { id, ownerId: session.user.id } });   // ownership in the query
}
```

## IDOR and missing authorization (not detectable by a line scanner)
Broken object-level authorization is the most common serious web flaw and needs review, because the bug is a missing check. In the baseline, Juice Shop `GET /rest/basket/1` returned the admin's basket to any logged-in user.
- For every route that takes an id, enforce ownership on the server: `WHERE id = ? AND user_id = ?`, or check the loaded object's owner against the session user.
- Authorize on every request, not only in the UI; deny by default.
- Use unguessable ids as defense in depth, never as the control.
- Add a test per resource: user A requests user B's object and must receive 403 or 404 ([regression-tests](regression-tests.md)).
- The agent audits this systematically with the route authorization matrix in [triage](triage.md).

## Cross-tenant access (route review: cross-tenant)
In a multi-tenant app, objects belong to an organization, workspace or account, not only to a user. The common miss: the handler checks that the caller is logged in, or that the object's `userId` matches for personal data, but loads shared org objects (invoices, projects, exports, webhooks, API keys) by ID alone. Any customer can then enumerate IDs and read or change another customer's data; automated attackers sign up for two tenants and replay every ID-taking route across them.

- Scope every query on a tenant-owned model to the caller's tenant, taken from the session, never from the request: `Invoice.findOne({ where: { id, orgId: session.orgId } })`, `Invoice.objects.get(pk=pk, org=request.user.org)`, `WHERE id = $1 AND org_id = $2`.
- If the path or body names a tenant (`/orgs/:orgId/...`), check it against the caller's memberships before using it, then still scope the query.
- Enforce it below the handler where you can: a repository or ORM default scope (Rails `default_scope`, a Prisma extension, Hibernate filters), or PostgreSQL row-level security keyed on a per-request `app.current_org` setting, so a forgotten `WHERE` can't leak.
- Background jobs, exports, webhooks and search indexes need the same scope; they're where it's forgotten.

## Verify
Rerun the scanner for redirects and CSRF. For IDOR, run the two-user test above.
