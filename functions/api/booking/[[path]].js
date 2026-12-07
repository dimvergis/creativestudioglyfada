// csg-booking — availability + booking requests for Creative Studio Glyfada
// Served as a Cloudflare Pages Function at /api/booking/*.
// Reads busy times from the studio Google Calendar (freeBusy) and writes each
// new request as a pending event. Secrets: GOOGLE_SA_JSON. Vars: CAL_ID.
const TZ = "Europe/Athens";
const ALLOWED = [
  "https://creativestudioglyfada.gr",
  "https://www.creativestudioglyfada.gr",
  "https://creativestudioglyfada.pages.dev",
];
const TYPES = {
  studio_half: { h: 4, price: 150, title: "Studio · Μισή μέρα" },
  studio_full: { h: 8, price: 250, title: "Studio · Ολόκληρη μέρα" },
  daylight: { h: 8, price: 350, title: "Daylight · Ολόκληρη μέρα" },
};
const ASSISTANT = 50;

function cors(req) {
  const o = req.headers.get("Origin") || "";
  const ok = ALLOWED.includes(o) || o.endsWith(".creativestudioglyfada.pages.dev");
  return {
    "Access-Control-Allow-Origin": ok ? o : ALLOWED[0],
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    Vary: "Origin",
  };
}
const json = (req, data, status = 200, extra = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...cors(req), ...extra },
  });

// ---- time helpers (Europe/Athens) ----
const fmt = new Intl.DateTimeFormat("en-GB", {
  timeZone: TZ, year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", hourCycle: "h23",
});
function utcToLocal(ms) {
  const p = Object.fromEntries(fmt.formatToParts(new Date(ms)).map((x) => [x.type, x.value]));
  return `${p.year}-${p.month}-${p.day}T${p.hour}:${p.minute}`;
}
function offsetMs(ms) {
  const l = utcToLocal(ms);
  const asUtc = Date.UTC(+l.slice(0, 4), +l.slice(5, 7) - 1, +l.slice(8, 10), +l.slice(11, 13), +l.slice(14, 16));
  return asUtc - Math.floor(ms / 60000) * 60000;
}
function localToUtc(date, time) {
  const guess = Date.UTC(+date.slice(0, 4), +date.slice(5, 7) - 1, +date.slice(8, 10), +time.slice(0, 2), +time.slice(3, 5));
  let ms = guess - offsetMs(guess);
  ms = guess - offsetMs(ms);
  return ms;
}

// ---- Google auth (service account JWT) ----
let tokenCache = { t: null, exp: 0 };
const b64u = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const b64uStr = (s) => b64u(new TextEncoder().encode(s));
async function gToken(env) {
  if (tokenCache.t && Date.now() < tokenCache.exp) return tokenCache.t;
  const sa = JSON.parse(env.GOOGLE_SA_JSON);
  const iat = Math.floor(Date.now() / 1000);
  const head = b64uStr(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = b64uStr(JSON.stringify({
    iss: sa.client_email, scope: "https://www.googleapis.com/auth/calendar",
    aud: "https://oauth2.googleapis.com/token", iat, exp: iat + 3600,
  }));
  const pem = sa.private_key.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  const der = Uint8Array.from(atob(pem), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(`${head}.${claim}`));
  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: `grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=${head}.${claim}.${b64u(sig)}`,
  });
  const d = await r.json();
  if (!d.access_token) throw new Error("google auth: " + JSON.stringify(d));
  tokenCache = { t: d.access_token, exp: Date.now() + 50 * 60 * 1000 };
  return d.access_token;
}

async function busy(env, fromMs, toMs) {
  const tok = await gToken(env);
  const r = await fetch("https://www.googleapis.com/calendar/v3/freeBusy", {
    method: "POST",
    headers: { Authorization: `Bearer ${tok}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      timeMin: new Date(fromMs).toISOString(), timeMax: new Date(toMs).toISOString(),
      timeZone: TZ, items: [{ id: env.CAL_ID }],
    }),
  });
  const d = await r.json();
  const cal = d.calendars && d.calendars[env.CAL_ID];
  if (!cal || (cal.errors && cal.errors.length)) throw new Error("freeBusy: " + JSON.stringify(d));
  return cal.busy.map((b) => [Date.parse(b.start), Date.parse(b.end)]);
}

// ---- handlers ----
async function availability(req, env) {
  const m = new URL(req.url).searchParams.get("month") || "";
  if (!/^\d{4}-\d{2}$/.test(m)) return json(req, { error: "month" }, 400);
  const [y, mo] = m.split("-").map(Number);
  const from = localToUtc(m + "-01", "00:00") - 24 * 3600e3;
  const next = mo === 12 ? `${y + 1}-01-01` : `${y}-${String(mo + 1).padStart(2, "0")}-01`;
  const to = localToUtc(next, "00:00") + 2 * 24 * 3600e3;
  const list = await busy(env, from, to);
  return json(req, {
    month: m,
    busy: list.map(([s, e]) => ({ s: utcToLocal(s), e: utcToLocal(e) })),
  }, 200, { "Cache-Control": "no-store" });
}

const clean = (v, n = 200) => String(v || "").replace(/[\u0000-\u001f]/g, " ").trim().slice(0, n);

async function book(req, env) {
  let b;
  try { b = await req.json(); } catch { return json(req, { error: "bad_json" }, 400); }
  if (b.website) return json(req, { ok: true }); // honeypot
  const type = TYPES[b.type];
  const date = clean(b.date, 10), start = clean(b.start, 5);
  const name = clean(b.name, 80), phone = clean(b.phone, 30), email = clean(b.email, 120);
  if (!type || !/^\d{4}-\d{2}-\d{2}$/.test(date) || !/^([01]\d|2[0-3]):(00|30)$/.test(start))
    return json(req, { error: "invalid_slot" }, 400);
  if (name.length < 2 || phone.replace(/\D/g, "").length < 8 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
    return json(req, { error: "invalid_contact" }, 400);

  const s = localToUtc(date, start), e = s + type.h * 3600e3;
  if (s < Date.now() + 3600e3 || s > Date.now() + 400 * 24 * 3600e3) return json(req, { error: "invalid_date" }, 400);

  // simple rate limit: 5 requests / hour / IP
  const ip = req.headers.get("CF-Connecting-IP") || "x";
  const rk = "rl:" + ip;
  const n = +(await env.BOOK_KV.get(rk)) || 0;
  if (n >= 5) return json(req, { error: "rate_limited" }, 429);
  await env.BOOK_KV.put(rk, String(n + 1), { expirationTtl: 3600 });

  const taken = await busy(env, s, e);
  if (taken.some(([bs, be]) => bs < e && be > s)) return json(req, { error: "taken" }, 409);

  const assistant = !!b.assistant;
  const total = type.price + (assistant ? ASSISTANT : 0);
  const company = clean(b.company, 80), notes = clean(b.notes, 1000);
  const endLocal = utcToLocal(e);
  const desc = [
    "ΑΙΤΗΜΑ ΑΠΟ ΤΟ SITE — προς επιβεβαίωση",
    "",
    `Χώρος: ${type.title}`,
    `Ώρα: ${start} – ${endLocal.slice(11)}${endLocal.slice(0, 10) !== date ? " (" + endLocal.slice(0, 10) + ")" : ""}`,
    `Βοηθός: ${assistant ? "Ναι (+50€)" : "Όχι"}`,
    `Σύνολο: ${total}€ + ΦΠΑ`,
    "",
    `Όνομα: ${name}`,
    company ? `Εταιρεία/Brand: ${company}` : null,
    `Τηλέφωνο: ${phone}`,
    `Email: ${email}`,
    notes ? `\nΣχόλια: ${notes}` : null,
    "",
    "Για επιβεβαίωση: σβήσε το «ΑΙΤΗΜΑ» από τον τίτλο.",
  ].filter((x) => x !== null).join("\n");

  const tok = await gToken(env);
  const r = await fetch(`https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(env.CAL_ID)}/events`, {
    method: "POST",
    headers: { Authorization: `Bearer ${tok}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      summary: `ΑΙΤΗΜΑ · ${type.title} · ${name}${company ? " (" + company + ")" : ""}`,
      description: desc,
      start: { dateTime: `${date}T${start}:00`, timeZone: TZ },
      end: { dateTime: `${endLocal}:00`, timeZone: TZ },
      colorId: "5",
    }),
  });
  if (!r.ok) throw new Error("insert: " + (await r.text()));
  const ev = await r.json().catch(() => ({}));

  // email notification to the studio (never blocks the booking)
  let mail = "off";
  if (env.MAILER) {
    const [yy, mm, dd] = date.split("-").map(Number);
    const dayName = new Intl.DateTimeFormat("el-GR", { weekday: "long", day: "numeric", month: "long", year: "numeric", timeZone: "UTC" })
      .format(new Date(Date.UTC(yy, mm - 1, dd)));
    const subject = `Νέο αίτημα κράτησης · ${dayName} · ${start}–${endLocal.slice(11)} · ${name}`;
    const text = [`Νέο αίτημα από το site για ${dayName}.`, "", desc.replace(/^ΑΙΤΗΜΑ ΑΠΟ ΤΟ SITE — προς επιβεβαίωση\n\n/, ""),
      ev.htmlLink ? `\nΆνοιγμα στο calendar: ${ev.htmlLink}` : "", "", "Απάντησε σε αυτό το email για να γράψεις απευθείας στον πελάτη."].join("\n");
    try {
      const mr = await env.MAILER.fetch("https://mailer/send", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ subject, text, replyTo: email }),
      });
      mail = mr.ok ? "sent" : "failed: " + (await mr.text()).slice(0, 200);
    } catch (err) { mail = "failed: " + String(err).slice(0, 200); }
  }
  return json(req, { ok: true, total, end: endLocal, mail });
}

const handler = {
  async fetch(req, env) {
    const url = new URL(req.url);
    url.pathname = url.pathname.replace(/^\/api\/booking/, "");
    if (req.method === "OPTIONS") return new Response(null, { headers: cors(req) });
    try {
      if (!env.GOOGLE_SA_JSON) return json(req, { error: "not_configured" }, 503);
      if (url.pathname === "/availability" && req.method === "GET") return await availability(req, env);
      if (url.pathname === "/book" && req.method === "POST") return await book(req, env);
      if (url.pathname === "/status") {
        await gToken(env);
        const t = Date.now();
        await busy(env, t, t + 3600e3);
        return json(req, { ready: true });
      }
      return json(req, { error: "not_found" }, 404);
    } catch (err) {
      console.log(String(err));
      return json(req, { error: "server", detail: url.pathname === "/status" ? String(err).slice(0, 300) : undefined }, 500);
    }
  },
};

export const onRequest = (ctx) => handler.fetch(ctx.request, ctx.env);
