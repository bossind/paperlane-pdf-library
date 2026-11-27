import http from "node:http";

const PORT = Number(process.env.PORT || 10000);
const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/$/, "");
const SUPABASE_KEY = process.env.SUPABASE_PUBLISHABLE_KEY || "";
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || "https://paperlane-pdf-library.onrender.com";
const BUCKET = "paperlane-pdfs";
const MAX_BYTES = 50 * 1024 * 1024;

const headers = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff"
};
function send(res, status, body) {
  res.writeHead(status, headers);
  res.end(JSON.stringify(body));
}
function cors(req, res) {
  const origin = req.headers.origin;
  if (origin && origin === ALLOWED_ORIGIN) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Headers", "authorization,content-type,apikey");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,DELETE,OPTIONS");
  }
}
function tokenOf(req) {
  const value = req.headers.authorization || "";
  return value.startsWith("Bearer ") ? value.slice(7) : "";
}
async function supa(path, token = SUPABASE_KEY, options = {}) {
  const response = await fetch(`${SUPABASE_URL}${path}`, {
    ...options,
    headers: {
      apikey: SUPABASE_KEY,
      Authorization: `Bearer ${token || SUPABASE_KEY}`,
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...(options.headers || {})
    }
  });
  const raw = await response.text();
  let data;
  try { data = raw ? JSON.parse(raw) : null; } catch { data = raw; }
  if (!response.ok) {
    const error = new Error(data?.message || data?.error || `Supabase request failed (${response.status})`);
    error.status = response.status;
    throw error;
  }
  return data;
}
async function requireAdmin(req) {
  const token = tokenOf(req);
  if (!token) throw Object.assign(new Error("Please sign in again."), { status: 401 });
  const user = await supa("/auth/v1/user", token);
  if (!ADMIN_EMAIL || !user?.id || !user?.email_confirmed_at || String(user.email || "").trim().toLowerCase() !== ADMIN_EMAIL) {
    throw Object.assign(new Error("This account is not authorized as a Paperlane admin."), { status: 403 });
  }
  return { token, user };
}
async function readJson(req) {
  let body = "";
  for await (const chunk of req) {
    body += chunk;
    if (body.length > 128 * 1024) throw Object.assign(new Error("Request is too large."), { status: 413 });
  }
  return body ? JSON.parse(body) : {};
}

const server = http.createServer(async (req, res) => {
  cors(req, res);
  if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }
  try {
    if (!SUPABASE_URL || !SUPABASE_KEY) return send(res, 503, { error: "Backend configuration is incomplete." });
    const url = new URL(req.url, "http://localhost");
    if (req.method === "GET" && url.pathname === "/api/health") {
      return send(res, 200, { ok: true, service: "paperlane-api", maxPdfBytes: MAX_BYTES });
    }
    if (req.method === "GET" && url.pathname === "/api/documents") {
      const rows = await supa("/rest/v1/pdf_documents?select=id,title,description,share_slug,file_size_bytes,created_at&is_published=eq.true&order=created_at.desc");
      return send(res, 200, { documents: rows || [] });
    }
    const viewMatch = url.pathname.match(/^\/api\/documents\/([a-f0-9]{32})$/);
    if (req.method === "GET" && viewMatch) {
      const rows = await supa("/rest/v1/pdf_documents?select=id,title,description,share_slug,storage_path,file_size_bytes,created_at&share_slug=eq." + viewMatch[1] + "&is_published=eq.true&limit=1");
      if (!rows?.length) return send(res, 404, { error: "This PDF link is unavailable." });
      const item = rows[0];
      const signed = await supa("/storage/v1/object/sign/" + BUCKET + "/" + item.storage_path.split("/").map(encodeURIComponent).join("/"), SUPABASE_KEY, {
        method: "POST", body: JSON.stringify({ expiresIn: 300 })
      });
      return send(res, 200, { document: { id: item.id, title: item.title, description: item.description, fileSizeBytes: item.file_size_bytes }, signedUrl: SUPABASE_URL + "/storage/v1" + signed.signedURL });
    }
    if (req.method === "POST" && url.pathname === "/api/admin/verify") {
      const { user } = await requireAdmin(req);
      return send(res, 200, { ok: true, user: { email: user.email } });
    }
    if (req.method === "GET" && url.pathname === "/api/admin/documents") {
      const { token } = await requireAdmin(req);
      const rows = await supa("/rest/v1/pdf_documents?select=id,title,description,share_slug,storage_path,file_size_bytes,is_published,created_at&order=created_at.desc", token);
      return send(res, 200, { documents: rows || [] });
    }
    if (req.method === "POST" && url.pathname === "/api/admin/documents") {
      const { token } = await requireAdmin(req);
      const body = await readJson(req);
      if (!body.title || !body.storagePath || !Number.isSafeInteger(body.fileSizeBytes) || body.fileSizeBytes < 1 || body.fileSizeBytes > MAX_BYTES || body.mimeType !== "application/pdf") {
        return send(res, 400, { error: "Enter a title and upload a valid PDF up to 50 MB." });
      }
      if (!body.storagePath.startsWith("admin/") || body.storagePath.includes("..")) return send(res, 400, { error: "Invalid storage path." });
      const payload = {
        title: String(body.title).trim().slice(0, 180),
        description: String(body.description || "").trim().slice(0, 1000),
        storage_path: body.storagePath,
        file_size_bytes: body.fileSizeBytes,
        mime_type: "application/pdf",
        is_published: true
      };
      const rows = await supa("/rest/v1/pdf_documents?select=id,title,description,share_slug,file_size_bytes,created_at", token, {
        method: "POST",
        headers: { Prefer: "return=representation" },
        body: JSON.stringify(payload)
      });
      return send(res, 201, { document: rows[0] });
    }
    const deleteMatch = url.pathname.match(/^\/api\/admin\/documents\/([0-9a-f-]{36})$/);
    if (req.method === "DELETE" && deleteMatch) {
      const { token } = await requireAdmin(req);
      const rows = await supa("/rest/v1/pdf_documents?select=id,storage_path&id=eq." + deleteMatch[1] + "&limit=1", token);
      if (!rows?.length) return send(res, 404, { error: "PDF not found." });
      await supa("/storage/v1/object/" + BUCKET, token, { method: "DELETE", body: JSON.stringify({ prefixes: [rows[0].storage_path] }) });
      await supa("/rest/v1/pdf_documents?id=eq." + deleteMatch[1], token, { method: "DELETE" });
      return send(res, 200, { ok: true });
    }
    return send(res, 404, { error: "Not found." });
  } catch (error) {
    const status = error.status || 500;
    return send(res, status, { error: status >= 500 ? "The server could not complete the request." : error.message });
  }
});
server.listen(PORT, "0.0.0.0", () => console.log(`Paperlane API listening on ${PORT}`));
