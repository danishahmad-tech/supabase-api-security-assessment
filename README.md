# Supabase API Security Assessment

> Real-world security assessment identifying critical access control misconfigurations in a Supabase backend.

---

## Overview

This repository documents a security assessment performed on a Supabase-powered application backend.

The assessment revealed critical vulnerabilities caused by missing or misconfigured **Row Level Security (RLS)**, exposing sensitive user data and allowing unauthorized database manipulation via the public REST API — all using only the publicly distributed anon key.

All sensitive information (API keys, endpoints, emails) has been redacted for responsible disclosure.

---

## Findings Summary

| # | Finding | Severity |
|---|---------|----------|
| 1 | Unauthenticated read access to full user table | 🔴 Critical |
| 2 | Unauthorized data insertion via POST | 🔴 Critical |
| 3 | DELETE access unconfirmed — likely exposed | 🔴 Critical (assumed) |
| 4 | Missing / misconfigured Row Level Security | 🔴 Critical |
| 5 | Overexposed REST API table endpoint | 🟠 High |

---

## Finding 1 — Unauthenticated Data Access (Critical)

**The `/rest/v1/users` endpoint returned full user records with zero authentication.**

Any HTTP GET request using the public anon key succeeded with no session token, no role restriction, and no row filtering applied.

**Data exposed per record:**
- User UUIDs
- Email addresses
- Usernames
- Account metadata (verification timestamps, security flags)

**Proof of Concept:**
```bash
curl -X GET "https://<redacted>.supabase.co/rest/v1/users" \
  -H "apikey: <REDACTED>" \
  -H "Authorization: Bearer <REDACTED>"
```

**Impact:**
- Full user enumeration at scale
- Email harvesting for phishing and spam campaigns
- User identity mapping
- Credential stuffing attack preparation

---

## Finding 2 — Unauthorized Data Insertion (Critical)

**The same endpoint accepted unauthenticated POST requests, allowing arbitrary records to be written directly into the database.**

This means anyone with the public anon key could inject fake users — including setting privilege flags — without going through the application's registration flow.

**Proof of Concept:**
```bash
curl -X POST "https://<redacted>.supabase.co/rest/v1/users" \
  -H "apikey: <REDACTED>" \
  -H "Authorization: Bearer <REDACTED>" \
  -H "Content-Type: application/json" \
  -H "Prefer: return=representation" \
  -d '{
    "email": "attacker@demo.com",
    "username": "injected_user",
    "is_beta_tester": true,
    "email_verified_at": "2026-01-01T00:00:00Z"
  }'
```

**Impact:**
- Fake account injection bypassing registration entirely
- Privilege escalation via flag manipulation (`is_beta_tester`, etc.)
- Data poisoning — corrupts dashboards, user counts, analytics, exports
- Potential denial of service via bulk record injection
- Integrity violations detectable only via manual database audit

---

## Technical Note — public.users vs auth.users

During post-exploitation verification, injected records appeared in the **application dashboard** but not in the **Supabase Auth dashboard**. This is because Supabase operates two separate user stores:

| | `auth.users` | `public.users` *(affected)* |
|---|---|---|
| Purpose | Login credentials, sessions, JWTs | App-specific profile data and custom fields |
| Visible in | Supabase Auth dashboard | Application dashboard |
| Writable via anon key | ❌ No — protected internally | ✅ Yes — confirmed vulnerable |
| Enables login | Yes | No |

**What this means:**

Injected records **cannot authenticate** — no `auth.users` entry exists, so no login or session can be issued. However, the following impacts remain fully valid:

- If the app checks `public.users` for feature access (e.g. `is_beta_tester`), **privilege abuse is directly possible**
- Injected records pollute every application view, query, and export sourced from `public.users`
- Orphaned records can cause unexpected behavior in any JOIN between `public.users` and `auth.users`
- The typical Supabase architecture syncs `auth.users` → `public.users` via a trigger on real signups — injected records break this consistency and are difficult to audit at scale

---

## Finding 3 — DELETE Access (Critical — Unconfirmed)

HTTP DELETE was not tested during this assessment. Given the complete absence of RLS controls governing both GET and POST, DELETE access should be treated as a live risk until explicitly tested and restricted.

**If DELETE is unprotected:** an attacker could destroy user records in bulk, causing irreversible data loss.

---

## Finding 4 — Missing Row Level Security (Root Cause)

All findings trace to a single root cause: **Row Level Security (RLS) is disabled or misconfigured** on the `users` table.

In Supabase, when RLS is off — or a permissive policy such as `USING (true)` is active — the public `anon` role inherits unrestricted access to all table operations including SELECT, INSERT, UPDATE, and DELETE.

The public anon key is distributed to frontend clients by design. It should never grant direct table access without RLS enforcing strict row and operation-level restrictions.

---

## Finding 5 — Overexposed REST API Endpoint (High)

The `/rest/v1/users` endpoint directly exposes the underlying database table with no API-layer abstraction, field filtering, or rate limiting. This increases the attack surface and enables direct database querying over HTTP.

---

## Security Impact Summary

The combination of unrestricted read and write access creates a compound attack surface. Realistic exploitation scenarios include:

- Mass extraction of registered user emails
- Fake account injection at scale
- Privilege flag abuse to unlock restricted features
- Database integrity corruption affecting business logic
- Analytics and reporting poisoning
- Privacy law compliance violations depending on jurisdiction

---

## Remediation

### 1. Enable Row Level Security immediately
```sql
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
```

### 2. Remove any permissive public policies
```sql
DROP POLICY IF EXISTS "public read access" ON users;
DROP POLICY IF EXISTS "allow all" ON users;
```

### 3. Restrict reads to authenticated users only
```sql
CREATE POLICY "users can read own data"
ON users FOR SELECT
USING (auth.uid() = id);
```

### 4. Block anon INSERT and DELETE entirely
```sql
REVOKE INSERT ON users FROM anon;
REVOKE DELETE ON users FROM anon;
```

### 5. Additional recommendations
- Audit every table exposed under `/rest/v1/` for the same misconfiguration
- Never expose the Supabase service role key in client-side code
- Rotate the anon key if this endpoint was publicly accessible for any period
- Review Supabase logs for unauthorized access and injection attempts
- Audit existing records for injected or synthetic data
- Separate sensitive fields (email, auth metadata) from public profile data into distinct tables

---

## Responsible Disclosure

This assessment was conducted in a **controlled, authorized environment** with the explicit permission of the application owner.

All sensitive identifiers, including API keys, project endpoints, and real user data, have been fully redacted. No data was retained beyond the scope of this assessment. Injected test records were flagged to the developer for cleanup.

---

## About

**Danish Ahmad**
Aspiring Cybersecurity Specialist — focused on API security, backend misconfiguration analysis, and real-world vulnerability research.

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-blue?style=flat&logo=linkedin)](www.linkedin.com/in/danish-ahmad-digital-marketer)
[![GitHub](https://img.shields.io/badge/GitHub-Follow-black?style=flat&logo=github)](https://github.com/danishahmad-tech)
