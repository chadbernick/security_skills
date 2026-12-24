# sql-injection (A03 Injection): sqli-string-built, nosql-injection

As of: 2026-12-24. Maps to CWE-89 (SQL injection), CWE-943 (NoSQL injection).

## What it is
Request data is concatenated or interpolated into a query, so the attacker changes the query's meaning (login bypass, data dump, in some databases file or command access). NoSQL has the same flaw: request objects passed as query operators (`{"$ne": null}`, `$where`).

## Fix (change class: local)
Bind values as parameters. Never build the query string from input.

```php
// PHP (PDO)
$st = $pdo->prepare('SELECT * FROM users WHERE id = :id');
$st->execute([':id' => $_GET['id']]);
```
```python
# Python (DB-API / SQLAlchemy)
cur.execute("SELECT * FROM users WHERE name = ?", (name,))         # sqlite; psycopg uses %s placeholders
db.session.execute(text("SELECT * FROM users WHERE name = :n"), {"n": name})
```
```js
// Node (mysql2 / pg / sequelize)
await db.query('SELECT * FROM products WHERE name LIKE ?', [`%${q}%`]);
await sequelize.query('SELECT * FROM Users WHERE email = :email', { replacements: { email }, type: QueryTypes.SELECT });
```
```java
PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
ps.setInt(1, id);
```
- Dynamic identifiers (column, ORDER BY) cannot be bound: map input to a fixed allowlist.
- NoSQL: cast and validate types (`String(req.body.id)`), reject objects, never use `$where` with input, enable `sanitizeFilter` in Mongoose.
- Least-privilege DB account: the app user should not own the schema or read other apps' tables.

## Verify
Rerun the scanner. Live: send `' OR '1'='1` in the field; a fixed app returns no extra rows and no database error.

## Lab
Juice Shop `routes/login.ts` and `routes/search.ts` interpolate request fields into raw SQL (`'${req.body.email}'`), so a login bypass works. DVWA `sqli/source/low.php` and `medium.php` concatenate `$_REQUEST['id']`; `impossible.php` uses a prepared statement and is clean.
