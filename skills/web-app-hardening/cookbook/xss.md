# xss (A03 Injection): xss-reflected, xss-dom-sink, xss-template-unescaped

As of: 2026-12-24. Maps to CWE-79.

## What it is
Attacker-controlled text is rendered as HTML or script in a victim's browser: reflected (in the response), stored (saved then shown), or DOM (client code writes it into the page). Impact is session theft, actions as the victim, and defacement.

## Fix (change class: local)
Encode for the output context. Prefer frameworks that escape by default and avoid raw HTML sinks.

Reflected XSS outside PHP looks like `res.send('<p>' + req.query.q)` (Node), `return f"<p>{request.args['q']}</p>"` (Flask) and `response.getWriter().print(request.getParameter("q"))` (Java). Return JSON with `res.json()`/`jsonify()`, or render a template.

```php
echo htmlspecialchars($_GET['name'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
```
```python
# Jinja2 autoescape on (Flask default for .html). Use render_template, not render_template_string(user_input).
# Avoid |safe and Markup() on untrusted data.
```
```js
el.textContent = msg;                       // not innerHTML
// React: render {value}; avoid dangerouslySetInnerHTML. If HTML is required, sanitize first:
el.innerHTML = DOMPurify.sanitize(html);
// Angular: bind {{ value }} or [textContent]; avoid bypassSecurityTrustHtml and [innerHTML] with raw input.
```
- Server-side templates escape by default; these turn it off. Treat each as a raw-HTML sink and pass only sanitized HTML:

  | Engine | Escaped | Unescaped |
  | --- | --- | --- |
  | EJS | `<%= x %>` | `<%- x %>` |
  | Handlebars / Mustache | `{{ x }}` | `{{{ x }}}` |
  | Pug | `#{x}`, `p= x` | `!{x}`, `p!= x` |
  | Jinja2 / Nunjucks | `{{ x }}` | `{{ x\|safe }}`, `{% autoescape false %}` |
  | Twig | `{{ x }}` | `{{ x\|raw }}`, `{% autoescape false %}` |
  | JSP | `<c:out value="${x}"/>`, `${fn:escapeXml(x)}` | `${param.x}`, `<%= request.getParameter("x") %>` |
- Blacklists (`str_replace('<script>', '')`) are bypassable (`<img onerror=...>`, case, nesting). Encode instead.
- Add a Content-Security-Policy (`default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'`) as defense in depth.
- Set cookies `HttpOnly; Secure; SameSite=Lax` so XSS cannot read the session cookie.
- Stored XSS passes through a database, so a line scanner cannot see it. Review where saved user content is rendered.

## Verify
Rerun the scanner. Live: submit `"><img src=x onerror=alert(1)>`; a fixed app shows it as text.

## Lab
DVWA `xss_r/source/low.php` builds `'<pre>Hello ' . $_GET['name'] . '</pre>'`; `medium.php` and `high.php` use bypassable filters. Compare `impossible.php`.
