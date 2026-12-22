### `Overview`

- In addition to the analysis, this tool explains the risks that each missing or misconfigured security header can pose.

<img width="915" height="630" alt="fieldfront" src="https://github.com/user-attachments/assets/28d87746-93b2-4b90-976c-52aefae7f010" />


      | Path | Role |
      | --- | --- |
      | public/js/core/validator.js | Size, line and character limits |
      | public/js/core/parser.js | Status line, fields and repeated fields |
      | public/js/core/context.js  | Response context from status code and ContentType |
      | public/js/core/registry.js  | Rule validation and registration |
      | public/js/core/engine.js  | Runs rules, applies downgrades, sorts, freezes results |
      | public/js/core/logger.js  | Bounded in memory event log |
      | public/js/syntax/  | Tokenizers for CSP, cookies, structured fields, media types and origins |
      | public/js/rules/   | Rule table |
      | public/js/render/ | DOM, text and JSON output |

### `Run`

- Deploy the contents of `public/` as they are. The page must be served over HTTP or HTTPS, because browsers do not load ES modules from `file://`.
- For a local copy, run `node tools/serve.js` and open http://127.0.0.1:8080.

### `Nginx`

- Copy `public/` to `/var/www/fieldline`.
- Copy `deploy/security-headers.nginx.conf` to `/etc/nginx/snippets/fieldline-security-headers.conf`.
- Copy `deploy/fieldline.nginx.conf` to your sites directory. Replace `fieldline.example` and the certificate paths.
- Run `nginx -t`, then reload.

### `Apache 2.4`

- Enable `ssl` and `headers`.
- Copy `deploy/fieldline.apache.conf` to your sites directory. Replace the host name and certificate paths.
- Run `apachectl configtest`, then reload.

- `ServerTokens` and `TraceEnable` are server-wide settings. Remove them from the file if another site on the host needs different values.
- `Strict-Transport-Security` is sent with `includeSubDomains`. Remove that directive if a subdomain of the chosen host still needs plain HTTP.
- `frame-ancestors` has no effect in a meta element, so it exists only in the server configuration. The meta policy in `index.html` is a second layer and does not replace the real header.


### `Add a rule`

- Create an entry and add its set to `RULE_SETS` in `public/js/rules/index.js`.

| Field | Meaning |
| --- | --- |
| `id`, `header` | Unique lower-case id and display name |
| `fields` | Lower-case header names the rule reads |
| `applies(context, response)` | Returns `{ level, reason }`, where level is `full`, `reduced` or `none` |
| `evaluate({ field, response, context })` | Returns `{ issues, notes, residual, observed }`, all optional |
| `severity` | Default severity: `info`, `low`, `medium` or `high` |
| `exposure`, `recommended`, `remediation` | Text shown to the user |
| `difference` | Optional: how the two OWASP sources differ |
| `references` | At least one `{ label, url }` with an https URL |

- An issue is `{ status, severity, text }`. Without `severity` or `text`, the rule defaults apply. A `reduced` rule turns failures into warnings and lowers severity one step.
