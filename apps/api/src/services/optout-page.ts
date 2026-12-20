import { escapeHtml } from '../lib/security';

export interface OptOutPageOptions {
  abuseEmail: string;
  contactUrl: string;
  homeUrl: string;
  domain?: string;
  reason?: string;
  error?: string;
  success?: boolean;
}

const PAGE_CSS = `
:root { color-scheme: light; --ink:#0b1b2b; --muted:#53657a; --brand:#0f766e; --brand-strong:#115e59; --line:rgba(203,213,225,.75); }
* { box-sizing: border-box; }
html { background:#f4f8ff; }
body {
  margin:0;
  min-height:100vh;
  color:var(--ink);
  font-family: 'Segoe UI Variable Display', 'Segoe UI', system-ui, -apple-system, Roboto, Arial, sans-serif;
  line-height:1.6;
  background:
    radial-gradient(900px 520px at 88% -10%, rgba(125,211,252,.4), transparent 62%),
    radial-gradient(800px 520px at -6% 12%, rgba(167,243,208,.44), transparent 60%),
    radial-gradient(760px 460px at 52% 112%, rgba(196,181,253,.25), transparent 62%),
    linear-gradient(180deg,#f9fcff 0%,#f2f7ff 48%,#f8fbff 100%);
  background-attachment: fixed;
}
main { max-width: 820px; margin: 0 auto; padding: 36px 20px 64px; }
a { color:var(--brand); font-weight:650; text-underline-offset:3px; }
a:hover { color:var(--brand-strong); }
:focus-visible { outline: 3px solid #0d9488; outline-offset: 3px; border-radius: 10px; }
.topbar { display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; margin-bottom: 30px; }
.brand { display:inline-flex; align-items:center; gap:10px; text-decoration:none; color:var(--ink); font-weight:850; font-size:1.08rem; letter-spacing:-.02em; }
.brand-mark {
  display:inline-flex; width:38px; height:38px; align-items:center; justify-content:center; border-radius:12px;
  background: linear-gradient(145deg,#5eead4 0%,#14b8a6 40%,#0f766e 100%);
  color:#fff; font-size:1rem; font-weight:900; text-shadow:0 2px 3px rgba(4,47,46,.4);
  box-shadow: inset 0 1px 0 rgba(255,255,255,.6), inset 0 -3px 6px rgba(4,47,46,.3), 0 12px 20px -10px rgba(13,148,136,.65);
  transform: rotate(-6deg);
}
.back-link {
  display:inline-flex; align-items:center; border-radius:10px; padding:7px 11px; font-size:.84rem; font-weight:750;
  color:#334155; text-decoration:none; background:rgba(255,255,255,.65); border:1px solid rgba(255,255,255,.9);
  box-shadow: inset 0 1px 0 #fff, 0 8px 18px -14px rgba(20,57,102,.35);
}
.back-link:hover { color:var(--brand-strong); background:#fff; }
.eyebrow {
  display:inline-flex; align-items:center; gap:7px; margin:0 0 14px; padding:6px 12px; border-radius:999px;
  border:1px solid rgba(16,185,129,.26); background:linear-gradient(135deg,#ecfdf5,#f0f9ff); color:#047857;
  font-size:.68rem; font-weight:800; letter-spacing:.12em; text-transform:uppercase; line-height:1.2;
  box-shadow: inset 0 1px 0 #fff, 0 8px 18px -12px rgba(5,150,105,.5);
}
h1 { font-size: clamp(2rem, 5vw, 2.75rem); margin: 0 0 12px; line-height:1.08; letter-spacing:-.035em; font-weight:850; color:#0b1b2b; }
h2 { font-size: 1.2rem; margin: 0 0 10px; line-height:1.25; letter-spacing:-.015em; }
.lead { margin: 0 0 28px; max-width: 40rem; color:var(--muted); font-size: 1.04rem; line-height:1.7; }
p { margin: 9px 0; }
section {
  position: relative;
  background: linear-gradient(150deg, rgba(255,255,255,.94), rgba(255,255,255,.7));
  border:1px solid rgba(255,255,255,.92);
  border-radius: 24px;
  padding: 26px;
  margin-top: 18px;
  box-shadow: inset 0 1px 0 rgba(255,255,255,.95), 0 28px 58px -38px rgba(20,57,102,.36), 0 10px 24px -20px rgba(20,57,102,.2);
  -webkit-backdrop-filter: blur(16px);
  backdrop-filter: blur(16px);
}
label { display:block; font-weight:750; font-size:.9rem; margin-bottom: 5px; }
input, textarea {
  width:100%; font:inherit; color:var(--ink); font-size:.98rem; line-height:1.5;
  background: linear-gradient(180deg,#fff,#f8fbff);
  border:1px solid rgba(148,163,184,.5);
  border-radius: 13px; padding: 11px 13px;
  box-shadow: inset 0 2px 5px rgba(15,23,42,.05), 0 1px 0 #fff;
  transition: border-color .2s ease, box-shadow .2s ease;
}
input::placeholder, textarea::placeholder { color:#94a3b8; }
input:focus-visible, textarea:focus-visible { outline: none; border-color:#14b8a6; box-shadow: 0 0 0 4px rgba(20,184,166,.16), inset 0 2px 5px rgba(15,23,42,.04); }
button {
  margin-top: 16px; font:inherit; font-weight:800; font-size:.92rem; color:#fff; border:1px solid rgba(13,148,136,.55);
  border-radius: 14px; padding: 12px 20px; cursor:pointer; line-height:1.2;
  background: linear-gradient(180deg,#2dd4bf 0%,#0d9488 52%,#0f766e 100%);
  box-shadow: inset 0 1px 0 rgba(255,255,255,.5), inset 0 -2px 0 rgba(4,78,70,.35), 0 16px 28px -12px rgba(13,148,136,.68), 0 4px 10px -4px rgba(13,148,136,.4);
  transition: transform .2s cubic-bezier(.2,.8,.2,1), box-shadow .2s ease, filter .2s ease;
}
button:hover {
  transform: translateY(-2px); filter: saturate(1.06);
  box-shadow: inset 0 1px 0 rgba(255,255,255,.55), inset 0 -2px 0 rgba(4,78,70,.35), 0 22px 34px -12px rgba(13,148,136,.72), 0 6px 12px -4px rgba(13,148,136,.4);
}
button:active { transform: translateY(1px); }
.field { margin-top: 16px; }
.hint { color:var(--muted); font-size: .87rem; }
.alert, .ok {
  padding: 14px 16px; border-radius: 16px; margin-top: 16px;
  box-shadow: inset 0 1px 0 #fff, 0 14px 26px -22px rgba(15,58,110,.35);
}
.alert { border:1px solid rgba(253,164,175,.85); background: linear-gradient(145deg,#fff1f2,#fff7f7); color:#881337; }
.ok { border:1px solid rgba(110,231,183,.85); background: linear-gradient(145deg,#ecfdf5,#f0f9ff); color:#064e3b; }
.ok h2 { color:#065f46; }
footer { color:var(--muted); font-size: .86rem; margin-top: 24px; padding: 0 6px; text-align:center; }
@media (max-width: 560px) {
  main { padding: 24px 16px 48px; }
  section { padding: 20px; border-radius: 22px; }
}
@media print {
  body { background:#fff; }
  section { box-shadow:none; background:#fff; border-color:#ddd; }
}
`;

export function renderOptOutPage(options: OptOutPageOptions): string {
  const body = options.success
    ? `<div class="ok" role="status"><h2>Opt-out recorded</h2><p><strong>${escapeHtml(options.domain ?? '')}</strong> is now on the suppression list. Future audit requests for this domain will be refused.</p></div>
       <p><a href="${escapeHtml(options.homeUrl)}">Back to VigilForWhat</a></p>`
    : `<h2>Opt out a domain</h2>
       <p>Domain owners can ask VigilForWhat to stop passive audits of their domain. When you submit this form, the domain is added to the suppression list and new audit requests for it are refused. We do not ask for your name or email address.</p>
       ${options.error ? `<p class="alert" role="alert">${escapeHtml(options.error)}</p>` : ''}
       <form method="post" action="/api/opt-out">
         <div class="field">
           <label for="domain">Domain name</label>
           <input id="domain" name="domain" type="text" inputmode="url" autocomplete="off" required maxlength="2048" placeholder="example.com" value="${escapeHtml(options.domain ?? '')}" aria-describedby="domain-hint">
           <p class="hint" id="domain-hint">Enter the domain only, for example example.com.</p>
         </div>
         <div class="field">
           <label for="reason">Reason (optional)</label>
           <textarea id="reason" name="reason" rows="3" maxlength="500" aria-describedby="reason-hint">${escapeHtml(options.reason ?? '')}</textarea>
           <p class="hint" id="reason-hint">For example: “This domain is not used by our company” or “We received an unexpected audit notice”.</p>
         </div>
         <button type="submit">Opt out this domain</button>
       </form>`;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow">
  <title>Opt out and abuse reports — VigilForWhat</title>
  <style>${PAGE_CSS}</style>
</head>
<body>
<main id="main">
  <div class="topbar">
    <a class="brand" href="${escapeHtml(options.homeUrl)}"><span class="brand-mark" aria-hidden="true">V</span>VigilForWhat</a>
    <a class="back-link" href="${escapeHtml(options.homeUrl)}">Back to home</a>
  </div>
  <p class="eyebrow">Suppression and abuse</p>
  <h1>Opt out of audits or report abuse</h1>
  <p class="lead">VigilForWhat performs passive, outside-in audits from public sources only. We do not log in, send payloads, scan ports or test credentials.</p>
  <section aria-labelledby="optout-heading">
    <h2 id="optout-heading" class="sr-only" style="position:absolute;left:-9999px;">Opt out form</h2>
    ${body}
  </section>
  <section aria-labelledby="abuse-heading">
    <h2 id="abuse-heading">Report abuse</h2>
    <p>If you believe an audit or a request was abusive, unlawful or sent to a target that should be out of scope, contact us at <a href="mailto:${escapeHtml(options.abuseEmail)}">${escapeHtml(options.abuseEmail)}</a>. Include the domain and the audit ID if you have it. We review abuse reports and can suppress a domain from future audits.</p>
    <p class="hint">Contact and abuse information: <a href="${escapeHtml(options.contactUrl)}">${escapeHtml(options.contactUrl)}</a></p>
  </section>
  <footer>
    <p>This page works without JavaScript. Findings in our reports are observations, not legal conclusions.</p>
  </footer>
</main>
</body>
</html>`;
}
