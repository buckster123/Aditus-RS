//! Lean SSR catalog. Token is never inlined; HTMX-shaped fetches send Bearer.

use aditus::Entry;
use serde_json::Value;

pub fn chrome() -> String {
    r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Aditus catalog</title>
<style>
  :root { color-scheme: dark; }
  body { font: 14px/1.4 ui-sans-serif, system-ui, sans-serif; margin: 1.5rem; background: #111; color: #eee; }
  input, button { font: inherit; }
  table { border-collapse: collapse; width: 100%; margin-top: 1rem; }
  th, td { border-bottom: 1px solid #333; padding: .4rem .6rem; text-align: left; }
  .trust-caution { color: #e6b800; }
  .trust-quarantined { color: #e66; }
  .trust-allowed { color: #6c6; }
  .bar { display: flex; gap: .5rem; flex-wrap: wrap; align-items: center; }
  #inspect { margin-top: 1.5rem; white-space: pre-wrap; background: #1a1a1a; padding: 1rem; }
  .err { color: #e66; }
</style>
</head>
<body>
<h1>Aditus</h1>
<p>Operator catalog. Bearer required even on loopback. Token is not in this page.</p>
<div class="bar">
  <label>token <input id="tok" type="password" autocomplete="off"></label>
  <button type="button" id="load">load</button>
</div>
<table>
  <thead><tr><th>slug</th><th>kind</th><th>trust</th><th>enabled</th><th></th></tr></thead>
  <tbody id="rows"><tr><td colspan="5">paste token, then load</td></tr></tbody>
</table>
<div id="inspect"></div>
<script>
function bearer() {
  const t = document.getElementById('tok').value.trim() || sessionStorage.getItem('aditus_token') || '';
  if (t) sessionStorage.setItem('aditus_token', t);
  return t;
}
function hdrs() {
  return { 'Authorization': 'Bearer ' + bearer(), 'Accept': 'text/html' };
}
async function load() {
  const r = await fetch('/hx/rows', { headers: hdrs() });
  document.getElementById('rows').innerHTML = await r.text();
  if (!r.ok) document.getElementById('rows').innerHTML = '<tr><td class="err" colspan="5">'+r.status+' — Bearer required</td></tr>';
}
async function act(method, url, target) {
  const r = await fetch(url, { method, headers: hdrs() });
  const t = await r.text();
  if (target === 'inspect') document.getElementById('inspect').textContent = t;
  else { await load(); document.getElementById('inspect').textContent = t; }
}
document.getElementById('load').onclick = load;
document.getElementById('tok').addEventListener('change', () => { sessionStorage.setItem('aditus_token', bearer()); });
</script>
</body></html>"#
        .to_string()
}

pub fn rows(entries: &[Entry]) -> String {
    if entries.is_empty() {
        return "<tr><td colspan=\"5\">empty catalog</td></tr>".into();
    }
    entries
        .iter()
        .map(|e| {
            format!(
                "<tr>\
<td><a href=\"#\" onclick=\"act('GET','/hx/entries/{id}','inspect');return false\">{slug}</a></td>\
<td>{kind}</td>\
<td class=\"trust-{trust}\">{trust}</td>\
<td>{en}</td>\
<td>\
<button onclick=\"act('POST','/hx/entries/{id}/scan')\">scan</button> \
<button onclick=\"act('POST','/hx/entries/{id}/allow')\">allow</button> \
<button onclick=\"act('POST','/hx/entries/{id}/enable')\">enable</button> \
<button onclick=\"act('POST','/hx/entries/{id}/revoke')\">revoke</button>\
</td></tr>",
                id = e.id,
                slug = esc(&e.slug),
                kind = e.kind.as_str(),
                trust = e.trust.as_str(),
                en = if e.enabled { "yes" } else { "no" },
            )
        })
        .collect()
}

pub fn inspect_pre(card: &Value) -> String {
    serde_json::to_string_pretty(card).unwrap_or_else(|_| "{}".into())
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
