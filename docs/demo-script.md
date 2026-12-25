# Demo Script

1. Open the portal at `http://localhost:5173` and sign in as `demo_admin` (`DemoAdminPass1!`).
2. Review the **Dashboard**: real counts from the 50 synthetic NCRP complaints and indicator breakdown (no blue/green colours).
3. Open **Upload NCRP File**: upload a CSV/XLSX to demonstrate SHA-256 hashing, interactive column mapping (`Crime Additional Information` + suspect details), rejected-row reporting, defang restoration (`hxxp`/`[.]`), and prompt-injection flagging.
4. Open **Review Queue**: inspect domains ranked by deterministic risk level and complaint count; export **Consolidated CSV** (formula-escaped).
5. Open a **Website Record** (`/websites/:id`): view linked complaints, check blacklist status, risk breakdown, and evidence tabs.
6. Open **Relationship Graph**: observe shared CDN exclusion toggle.
7. Open **Admin**: inspect all versioned declarative red-flag rules (infrastructure, content, 16 payment rules, intelligence).
8. Open **Audit Log**: click **Verify SHA-256 Chain** to verify append-only tamper resistance.
