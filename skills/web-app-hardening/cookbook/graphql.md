# graphql (A04 Insecure Design): graphql-no-depth-limit, exposed-debug-surface (introspection)

As of: 2026-12-24. Maps to CWE-770 (no limits), CWE-200 (introspection). OWASP API Security 2023: API4 (unrestricted resource consumption), API1 and API5 (authorization in resolvers).

## What it is
- **Introspection and GraphiQL in production** hand an attacker the full schema, including admin mutations, in one request. Automated agents always ask.
- **No depth or cost limit:** a deeply nested query (`user { friends { friends { friends ... } } }`) or a batch of aliased queries exhausts the server. Batching (`[{query},{query},...]` or 500 aliases in one request) also bypasses per-request rate limits for login and OTP brute force.
- **Authorization at the gateway only:** each resolver that loads an object by ID needs its own ownership check, or every `node(id:)` lookup is an IDOR.

## Fix (change class: local)
```js
const server = new ApolloServer({
  schema,
  introspection: process.env.NODE_ENV !== 'production',
  validationRules: [depthLimit(8), createComplexityLimitRule(1000)],   // graphql-depth-limit, graphql-validation-complexity
  allowBatchedHttpRequests: false,
});
// or GraphQL Armor (@escape.tech/graphql-armor) for depth, cost, aliases and token limits together
```
```python
# Strawberry: extensions=[QueryDepthLimiter(max_depth=8), MaxAliasesLimiter(max_alias_count=15)]
# Graphene: depth_limit_validator(max_depth=8) in validation_rules; disable introspection with DisableIntrospection
```
```yaml
spring.graphql.graphiql.enabled: false     # and a MaxQueryDepthInstrumentation / MaxQueryComplexityInstrumentation bean
```
- Check authorization in every resolver (or a field-level directive) against the loaded object's owner and tenant.
- Rate-limit by operation cost, not by HTTP request.

## Verify
Rerun the scanner. Live: send `{__schema{types{name}}}` to production (rejected), a query nested ten levels deep (rejected), and a batch of 100 aliased login mutations (rejected or limited).
