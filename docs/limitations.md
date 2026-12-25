# Known Limitations & Honest Notes

1. **Docker not installed in dev sandbox:** `docker-compose.yml`, `backend/Dockerfile`, and `frontend/Dockerfile` are provided with pinned versions, but `docker compose up` was not executed on this machine.
2. **Playwright live browser capture:** Connection-time SSRF guard and passive HTML analyzer are implemented and tested; live Playwright headless screenshot capture requires the isolated capture container and filtering egress proxy in Docker.
3. **spaCy & Ollama:** Optional local inference hooks are wired cleanly and report `Not run` when spaCy or Ollama is unavailable/disabled.
4. **Live Domain Intelligence (WHOIS/RDAP/DNS/TLS/ASN):** Marked `Not run` / `Unknown` when offline — never guessed or fabricated.
5. **Notices & BSA Section 63 Certificates:** Generated strictly as **drafts for legal review and human completion/signing**; never auto-sent.
6. **Official Branding:** Uses a neutral placeholder SVG emblem and displays "Hackathon prototype" in the footer.
7. **Synthetic Data:** All 50 seeded complaints, `.test` domains, and demo blocklist entries are synthetic.
