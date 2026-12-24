# regression-tests: tests that keep a fix fixed

As of: 2026-12-24.

Every fix plan ends with a test in the repo's own runner, written against its real routes. These are templates: replace the routes, fixtures and login helper with the app's own. The agent writes them into the report or the `.patch` file; the engineer adds them.

## Two-user ownership test (BOLA / IDOR)
The single most useful test against automated attackers, who create two accounts and replay every `/{id}` route.

```js
// Jest + supertest
test('user B cannot read or change user A\'s order', async () => {
  const a = await loginAs('alice'), b = await loginAs('bob');
  const order = await request(app).post('/api/orders').set('Authorization', a).send({ item: 'x' }).expect(201);
  await request(app).get(`/api/orders/${order.body.id}`).set('Authorization', b).expect(res => expect([403, 404]).toContain(res.status));
  await request(app).put(`/api/orders/${order.body.id}`).set('Authorization', b).send({ price: 0 }).expect(res => expect([403, 404]).toContain(res.status));
});
```
```python
# pytest + Flask/FastAPI test client
def test_user_b_cannot_read_user_a_order(client, login):
    a, b = login("alice"), login("bob")
    oid = client.post("/api/orders", json={"item": "x"}, headers=a).json()["id"]
    assert client.get(f"/api/orders/{oid}", headers=b).status_code in (403, 404)
    assert client.put(f"/api/orders/{oid}", json={"price": 0}, headers=b).status_code in (403, 404)
```
```java
// JUnit 5 + MockMvc
mvc.perform(get("/api/orders/{id}", aliceOrderId).with(user("bob"))).andExpect(status().is(anyOf(is(403), is(404))));
```
```php
// PHPUnit + Laravel
$this->actingAs($bob)->getJson("/api/orders/{$aliceOrder->id}")->assertStatus(404);
```

## Cross-tenant test (multi-tenant apps)
Two users in two different tenants. User B, who is a member of tenant 2 only, must not reach an object in tenant 1, whether through the object's ID or by putting tenant 1's ID in the path.

```js
// Jest + supertest
test('a member of org 2 cannot reach org 1\'s invoice', async () => {
  const a = await loginAs('alice@org1'), b = await loginAs('bob@org2');
  const inv = await request(app).post('/api/orgs/1/invoices').set('Authorization', a).send({ amount: 10 }).expect(201);
  for (const url of [`/api/invoices/${inv.body.id}`, `/api/orgs/1/invoices/${inv.body.id}`, `/api/orgs/2/invoices/${inv.body.id}`])
    await request(app).get(url).set('Authorization', b).expect(res => expect([403, 404]).toContain(res.status));
});
```
```python
# pytest
def test_org2_member_cannot_reach_org1_invoice(client, login):
    a, b = login("alice@org1"), login("bob@org2")
    iid = client.post("/api/orgs/1/invoices", json={"amount": 10}, headers=a).json()["id"]
    for url in (f"/api/invoices/{iid}", f"/api/orgs/1/invoices/{iid}", f"/api/orgs/2/invoices/{iid}"):
        assert client.get(url, headers=b).status_code in (403, 404)
```
The third URL catches handlers that check the path's tenant against the caller but then load the object by ID alone.

## Mass assignment
```js
test('profile update ignores role', async () => {
  const a = await loginAs('alice');
  await request(app).patch('/api/me').set('Authorization', a).send({ name: 'A', role: 'admin' });
  expect((await db.user.findUnique({ where: { email: 'alice@example.com' } })).role).toBe('user');
});
```

## Injection and traversal
Send the cookbook's Verify payload to the handler and assert the safe behavior: no extra rows for `' OR '1'='1`, `400` for `../../etc/passwd`, the literal text back for `{{7*7}}`, a refused fetch for `http://169.254.169.254/`.

## Function-level authorization
For each admin route: a normal user gets 403, and an unauthenticated request gets 401.
