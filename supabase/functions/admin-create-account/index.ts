// Creates Parent, Student and Teacher accounts. The service-role key stays server-side.
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return Response.json({ error: "Method not allowed" }, { status: 405, headers: cors });
  try {
    const base = Deno.env.get("SUPABASE_URL")!;
    const anon = Deno.env.get("SUPABASE_ANON_KEY")!;
    const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const authHeader = req.headers.get("Authorization") || "";
    const token = authHeader.replace(/^Bearer\s+/i, "");
    if (!token) return Response.json({ error: "Admin sign-in required." }, { status: 401, headers: cors });

    const who = await fetch(base + "/auth/v1/user", { headers: { apikey: anon, Authorization: "Bearer " + token } });
    if (!who.ok) return Response.json({ error: "Please sign in again." }, { status: 401, headers: cors });
    const adminUser = await who.json();
    // Check the caller's own profile using their session token.
    // The profiles RLS policy permits users to read their own row.
    const adminProfileRes = await fetch(base + "/rest/v1/profiles?select=role&id=eq." + encodeURIComponent(adminUser.id), {
      headers: { apikey: anon, Authorization: "Bearer " + token }
    });
    const adminProfileText = await adminProfileRes.text();
    let adminProfiles: any[] = [];
    try { adminProfiles = JSON.parse(adminProfileText); } catch { adminProfiles = []; }
    if (!adminProfileRes.ok || adminProfiles?.[0]?.role !== "admin") {
      const actualRole = adminProfiles?.[0]?.role || "no profile";
      const signedInEmail = typeof adminUser.email === "string" ? adminUser.email : "unknown email";
      return Response.json({
        error: "Admin profile verification failed. Signed-in account: " + signedInEmail + ". Profile role found: " + actualRole + ". Profile lookup status: " + adminProfileRes.status + ". Please check the profiles SELECT policy."
      }, { status: 403, headers: cors });
    }

    const body = await req.json();
    const type = body.account_type;
    const loginId = typeof body.login_id === "string" ? body.login_id.trim() : "";
    const fullName = typeof body.full_name === "string" ? body.full_name.trim() : "";
    const password = typeof body.password === "string" ? body.password : "";
    const parentEmail = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    if (!["parent", "student", "teacher"].includes(type) || (type === "student" && loginId.length < 3) || fullName.length < 2 || password.length < 8 || (type !== "student" && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(parentEmail)))
      return Response.json({ error: "Enter a valid account type, ID, full name, password (at least 8 characters), and a valid parent email." }, { status: 400, headers: cors });

    const normalizedId = type === "student" ? loginId.toUpperCase() : null;
    // Check the unique student code before creating an Auth user. This avoids
    // leaving partial accounts when an administrator retries an existing ID.
    if (type === "student") {
      const existingStudentRes = await fetch(
        base + "/rest/v1/students?select=id&student_code=eq." + encodeURIComponent(normalizedId),
        { headers: { apikey: service, Authorization: "Bearer " + service } }
      );
      if (!existingStudentRes.ok) {
        throw new Error("Could not verify Student ID availability. Please try again.");
      }
      const existingStudents = await existingStudentRes.json();
      if (Array.isArray(existingStudents) && existingStudents.length > 0) {
        return Response.json({
          error: "Student ID " + normalizedId + " already exists. Use a new Student ID, for example EO-002."
        }, { status: 409, headers: cors });
      }
    }
    const syntheticEmail = type === "student" ? crypto.randomUUID() + "@accounts.ethio-oxford.invalid" : parentEmail;
    const created = await fetch(base + "/auth/v1/admin/users", {
      method: "POST",
      headers: { apikey: service, Authorization: "Bearer " + service, "Content-Type": "application/json" },
      body: JSON.stringify({ email: syntheticEmail, password, email_confirm: true, user_metadata: { full_name: fullName, account_type: type, role: type } })
    });
    const authResult = await created.json();
    if (!created.ok) {
      const msg = authResult?.msg || authResult?.message || "Could not create authentication account.";
      return Response.json({ error: msg }, { status: 400, headers: cors });
    }
    const userId = authResult.id;
    // The auth.users trigger create_user_profile() already inserts this profile.
    // Update that row instead of inserting a duplicate primary key.
    const profileRes = await fetch(base + "/rest/v1/profiles?id=eq." + encodeURIComponent(userId), {
      method: "PATCH",
      headers: { apikey: service, Authorization: "Bearer " + service, "Content-Type": "application/json", Prefer: "return=minimal" },
      body: JSON.stringify({ full_name: fullName, role: type, login_id: normalizedId, auth_email: syntheticEmail })
    });
    if (!profileRes.ok) {
      await fetch(base + "/auth/v1/admin/users/" + userId, { method: "DELETE", headers: { apikey: service, Authorization: "Bearer " + service } });
      const err = await profileRes.text();
      throw new Error("Profile creation failed: " + err);
    }

    if (type === "student") {
      const studentRes = await fetch(base + "/rest/v1/students", {
        method: "POST",
        headers: { apikey: service, Authorization: "Bearer " + service, "Content-Type": "application/json", Prefer: "return=minimal" },
        body: JSON.stringify({ student_code: normalizedId, full_name: fullName, grade: body.grade || null, section: body.section || null, status: "active", profile_id: userId })
      });
      if (!studentRes.ok) {
        await fetch(base + "/rest/v1/profiles?id=eq." + userId, { method: "DELETE", headers: { apikey: service, Authorization: "Bearer " + service } });
        await fetch(base + "/auth/v1/admin/users/" + userId, { method: "DELETE", headers: { apikey: service, Authorization: "Bearer " + service } });
        const err = await studentRes.text();
        throw new Error("Student record could not be created: " + err);
      }
    } else if (type === "parent" && typeof body.student_code === "string" && body.student_code.trim()) {
      const findStudent = await fetch(base + "/rest/v1/students?select=id&student_code=eq." + encodeURIComponent(body.student_code.trim().toUpperCase()), {
        headers: { apikey: service, Authorization: "Bearer " + service }
      });
      const found = await findStudent.json();
      if (!findStudent.ok || !found.length) throw new Error("Parent created, but the linked Student ID was not found. Add the child first, then link the parent.");
      const linkRes = await fetch(base + "/rest/v1/parent_students", {
        method: "POST",
        headers: { apikey: service, Authorization: "Bearer " + service, "Content-Type": "application/json", Prefer: "return=minimal" },
        body: JSON.stringify({ parent_id: userId, student_id: found[0].id })
      });
      if (!linkRes.ok) { const linkError = await linkRes.text(); throw new Error("Parent account was created, but linking the child failed (" + linkRes.status + "): " + linkError); }
    }

    if (type === "teacher") {
      const teacherRes = await fetch(base + "/rest/v1/teachers", {
        method: "POST",
        headers: { apikey: service, Authorization: "Bearer " + service, "Content-Type": "application/json", Prefer: "return=minimal" },
        body: JSON.stringify({ teacher_code: "TCH-" + crypto.randomUUID().replace(/-/g, "").slice(0, 8).toUpperCase(), profile_id: userId, full_name: fullName, email: parentEmail, phone: typeof body.phone === "string" ? body.phone.trim() : null, subject: typeof body.subject === "string" ? body.subject.trim() : null })
      });
      if (!teacherRes.ok) {
        await fetch(base + "/rest/v1/profiles?id=eq." + userId, { method: "DELETE", headers: { apikey: service, Authorization: "Bearer " + service } });
        await fetch(base + "/auth/v1/admin/users/" + userId, { method: "DELETE", headers: { apikey: service, Authorization: "Bearer " + service } });
        const err = await teacherRes.text();
        throw new Error("Teacher record could not be created: " + err);
      }
    }

    if (type === "student") {
      const mapRes = await fetch(base + "/rest/v1/academy_login_accounts", {
        method: "POST",
        headers: { apikey: service, Authorization: "Bearer " + service, "Content-Type": "application/json", Prefer: "return=minimal" },
        body: JSON.stringify({ user_id: userId, login_id: normalizedId, account_type: "student", auth_email: syntheticEmail })
      });
      if (!mapRes.ok) throw new Error("Student ID registration failed. Contact the system administrator.");
    }
    return Response.json({ success: true, login_id: normalizedId, account_type: type }, { headers: { ...cors, "Content-Type": "application/json" } });
  } catch (e) {
    return Response.json({ error: e?.message || "Account creation failed." }, { status: 500, headers: cors });
  }
});