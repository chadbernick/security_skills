# ssti (A03 Injection): ssti

As of: 2026-12-24. Maps to CWE-1336 (template injection), CWE-917 (expression language injection).

## What it is
The server compiles a template, or evaluates an expression, whose text comes from the request. Template engines can reach the language runtime, so this is code execution on the server, not just XSS. Automated attackers probe every reflected field with arithmetic payloads (`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`) and escalate when one evaluates.

| Stack | Dangerous | Safe |
| --- | --- | --- |
| Jinja2 / Flask | `render_template_string(user_text)`, `Template(user_text)`, `env.from_string(user_text)` | `render_template("page.html", name=user_text)` |
| Handlebars, EJS, Pug, Nunjucks, lodash | `Handlebars.compile(req.body.tpl)`, `ejs.render(req.query.t)`, `_.template(input)` | a fixed template file, with input passed as data |
| Twig, Smarty | `$twig->createTemplate($input)`, `$smarty->fetch('string:' . $input)` | `$twig->render('page.twig', ['name' => $input])` |
| Spring SpEL | `parser.parseExpression(input)` | a fixed expression with input bound as a variable, `SimpleEvaluationContext` |
| FreeMarker | `new Template("t", new StringReader(input), cfg)` | a template from the classpath; `TemplateClassResolver.SAFER_RESOLVER` or `ALLOWS_NOTHING_RESOLVER` |
| Thymeleaf | a view name built from input (`return "user/" + lang;`), which Thymeleaf preprocesses (`__${...}__`) | a fixed view name; map input through an allowlist |

## Fix (change class: local)
Templates are code. Load them from files you ship, and pass request data only as template variables.

```python
return render_template("greeting.html", name=request.args.get("name", ""))   # not render_template_string(...)
```
```js
const tpl = Handlebars.compile(fs.readFileSync('views/greeting.hbs', 'utf8'));   // compiled once, from a file
res.send(tpl({ name: req.query.name }));
```
```java
// StandardEvaluationContext is too powerful for input. If an expression is unavoidable:
EvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
```
- If users must author templates (email templates, CMS), use a logic-less engine in a sandbox (Jinja2 `SandboxedEnvironment`, Handlebars with no custom helpers, Liquid) and run rendering in a separate, low-privilege worker.

## Verify
Rerun the scanner. Live, on an app you're authorized to test: submit `{{7*7}}`, `${7*7}` and `<%= 7*7 %>` in the field; the response shows them literally, never `49`.
