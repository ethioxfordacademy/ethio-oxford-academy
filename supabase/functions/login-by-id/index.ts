// Supabase Edge Function: login-by-id
// Configure SUPABASE_URL, SUPABASE_ANON_KEY and SUPABASE_SERVICE_ROLE_KEY as function secrets.
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return Response.json({ error: "Method not allowed" }, { status: 405, headers: cors });
  try {
    const { login_id, password, account_type } = await req.json();
    if (typeof login_id !== "string" || typeof password !== "string" ||
        !["student", "parent"].includes(account_type) ||
        login_id.trim().length < 2 || password.length < 8) {
      return Response.json({ error: "Enter a valid ID and password." }, { status: 400, headers: cors });
    }
    const base = Deno.env.get("SUPABASE_URL")!;
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY")!;
    const query = new URLSearchParams({
      select: "auth_email,role",
      login_id: "eq." + login_id.trim(),
      role: "eq." + account_type,
      limit: "1",
    });
    const lookup = await fetch(base + "/rest/v1/profiles?" + query.toString(), {
      headers: { apikey: serviceKey, Authorization: "Bearer " + serviceKey },
    });
    if (!lookup.ok) throw new Error("Account lookup failed.");
    const rows = await lookup.json();
    if (!rows.length || !rows[0].auth_email) {
      return Response.json({ error: "ID or password is incorrect." }, { status: 401, headers: cors });
    }
    const auth = await fetch(base + "/auth/v1/token?grant_type=password", {
      method: "POST",
      headers: { "Content-Type": "application/json", apikey: anonKey },
      body: JSON.stringify({ email: rows[0].auth_email, password }),
    });
    const session = await auth.json();
    if (!auth.ok) return Response.json({ error: "ID or password is incorrect." }, { status: 401, headers: cors });
    return Response.json(session, { headers: { ...cors, "Content-Type": "application/json" } });
  } catch (_e) {
    return Response.json({ error: "Login service temporarily unavailable." }, { status: 500, headers: cors });
  }
});
