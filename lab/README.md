# Local vulnerable laboratory target

This target is intentionally vulnerable and is only for local testing:

- `/product?id=1` uses the `id` parameter in an unsafe SQLite query.
- `/product-like?q=notebook` uses `q` inside an unsafe quoted `LIKE` query.
- `/product-parenthesized?id=1` uses `id` inside nested SQL parentheses.
- `/search?q=notebook` reflects `q` into HTML text without escaping.
- `/profile?name=visitor` reflects `name` into an HTML attribute without escaping.
- `/message?text=hello` reflects `text` into a JavaScript string without escaping.
- `/sqli-comment-obfuscated?id=1`, `/sqli-like-wildcard?q=notebook`, and
  `/sqli-parenthesis-filter?id=1` are constrained SQLi fixtures that only expose
  their vulnerable response for comment-separated grammar variants.
- `/xss-unquoted-attribute?value=hello`, `/xss-js-template?value=hello`, and
  `/xss-filtered-tag?value=hello` exercise unquoted attributes, template literals,
  and common-tag filtering.
- `/xss-json-string?value=hello`, `/xss-js-expression?value=hello`, and
  `/xss-quoted-href?value=hello` remove angle brackets while leaving JavaScript
  string, JavaScript expression, and quoted-attribute breakout paths.
- `/xxe-wrapped?document=...` is a safe XML fixture. It only returns
  `XXE-LAB-MARKER` when an adapted `request` document references the local
  `/xxe-fixture`; it never reads files or contacts external hosts.
- `/control/search?q=hello` is an escaped non-vulnerable XSS control.

It listens on port `8000` inside Docker and is not published to the host by default.
The Compose scanner uses `--llm-disabled` so the native SQLi and XSS detectors are
tested without OpenRouter access.
