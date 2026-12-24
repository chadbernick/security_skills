# mass-assignment (A01 Broken Access Control): mass-assignment

As of: 2026-12-24. Maps to CWE-915. OWASP API Security 2023: API3 (broken object property level authorization).

## What it is
The handler writes the whole request body onto a model: `User.create(req.body)`, `Object.assign(user, req.body)`, `Model(**request.json)`, `$user->fill($request->all())`, a Spring `@ModelAttribute` entity, a DRF serializer with `fields = '__all__'`. The client then sets fields the form never showed: `role: "admin"`, `isVerified: true`, `tenantId`, `price`, `balance`, `ownerId`. Automated attackers add these fields to every create and update request they replay, because it costs nothing to try.

## Fix (change class: local)
Copy only the fields this caller may change, by name.

```js
const { name, email } = req.body;                         // allowlist
await User.update({ name, email }, { where: { id: req.user.id } });
// Prisma: data: { name: body.name }, never data: req.body
// Mongoose: mark sensitive paths `immutable` or `select: false`, and use a validated DTO (zod, joi)
```
```python
class ProfileUpdate(BaseModel):                           # pydantic: unknown fields rejected
    model_config = ConfigDict(extra="forbid")
    name: str
    email: EmailStr
user.update(**ProfileUpdate(**request.json).model_dump())
# DRF: fields = ["name", "email"]; read_only_fields = ["role", "is_staff"]
```
```php
$user->fill($request->only(['name', 'email']));           // Laravel: and keep $fillable short; never $guarded = []
```
```java
public record ProfileUpdate(@NotBlank String name, @Email String email) {}   // bind a DTO, not the entity
```
- Separate DTOs for create and update, and for admin and user endpoints. The admin endpoint is the only place `role` is writable.
- Reject unknown fields rather than ignoring them, so probing shows up in logs.

## Verify
Rerun the scanner. Live: send the normal update request with an extra `"role":"admin"` (and `"isAdmin":true`, `"tenantId":"<another tenant>"`); the stored record must not change those fields. Add that as a regression test (cookbook/regression-tests.md).
