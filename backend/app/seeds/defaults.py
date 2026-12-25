import json

from sqlalchemy.orm import Session

from app.db.models.intelligence import (
    BlacklistEntry,
    BlacklistSource,
    FraudCategory,
    NoticeTemplate,
    RuleDefinition,
)

SEED_RULES = [
    # Infrastructure
    ("INF-01", "infrastructure", "Recently registered domain", "Domain registered less than 90 days ago.", 15, "domain.age_days", "lt", 90, "domain_intel"),
    ("INF-02", "infrastructure", "Registration unavailable/private", "WHOIS/RDAP registration details unavailable or redacted.", 8, "domain.registration_private", "eq", True, "domain_intel"),
    ("INF-03", "infrastructure", "Changing infrastructure", "Frequent DNS/IP changes observed across history.", 12, "domain.frequent_dns_change", "eq", True, "domain_intel"),
    ("INF-04", "infrastructure", "Known malicious hosting", "Hosting ASN/IP matches known malicious infrastructure list.", 20, "domain.malicious_hosting", "eq", True, "domain_intel"),
    ("INF-05", "infrastructure", "Suspicious domain cluster", "Domain shares non-CDN infrastructure with multiple flagged domains.", 14, "infra.cluster_size", "gte", 3, "infra_correlation"),
    ("INF-06", "infrastructure", "Typosquatting / look-alike", "Domain closely resembles a known brand or government domain.", 16, "correlation.has_lookalike", "eq", True, "correlation"),
    ("INF-07", "infrastructure", "Blacklist match", "Domain matched an authorised blacklist source.", 25, "blacklist.confirmed", "eq", True, "blacklist"),
    ("INF-08", "infrastructure", "Suspicious certificate", "TLS certificate missing, self-signed, or mismatched.", 10, "domain.suspicious_cert", "eq", True, "domain_intel"),
    # Content
    ("CNT-01", "content", "Misleading claims", "Page contains exaggerated or misleading claims.", 12, "capture.has_suspicious_claims", "eq", True, "capture"),
    ("CNT-02", "content", "Fake government/financial identity", "Content impersonates a government or banking institution.", 22, "content.impersonation_flag", "eq", True, "capture"),
    ("CNT-03", "content", "Unrealistic returns", "Promises guaranteed/unrealistic investment returns.", 18, "content.unrealistic_returns", "eq", True, "capture"),
    ("CNT-04", "content", "Urgent payment demand", "Pressures user for urgent payment or KYC.", 15, "content.urgent_demand", "eq", True, "capture"),
    ("CNT-05", "content", "Sensitive data requests", "Requests password, OTP, PIN, or card details.", 20, "capture.has_sensitive_form", "eq", True, "capture"),
    ("CNT-06", "content", "Fake support contacts", "Uses personal mobile/Telegram as official support contact.", 10, "content.personal_support", "eq", True, "capture"),
    ("CNT-07", "content", "Fake login page", "Login form on suspicious or newly registered domain.", 20, "capture.has_login_form", "eq", True, "capture"),
    ("CNT-08", "content", "Brand/domain mismatch", "Displayed brand does not match domain name.", 16, "content.brand_mismatch", "eq", True, "capture"),
    ("CNT-09", "content", "Suspicious redirects", "URL redirects across multiple unrelated domains.", 14, "capture.suspicious_redirect", "eq", True, "capture"),
    ("CNT-10", "content", "Hidden / instruction-like text", "Hidden CSS/comment text attempts prompt manipulation.", 18, "capture.has_hidden_instructions", "eq", True, "capture"),
    # Payment (16 red flags)
    ("PAY-01", "payment", "Anonymous transfer", "Requests anonymous or untraceable transfer.", 18, "payment.anonymous_transfer", "eq", True, "payment"),
    ("PAY-02", "payment", "Personal bank account", "Uses personal bank account for commercial/official claim.", 16, "payment.personal_account", "eq", True, "payment"),
    ("PAY-03", "payment", "Unrelated third party", "Beneficiary is an unrelated third party.", 16, "payment.unrelated_third_party", "eq", True, "payment"),
    ("PAY-04", "payment", "UPI ID entity mismatch", "UPI ID does not match the claimed business/entity.", 18, "payment.upi_mismatch", "eq", True, "payment"),
    ("PAY-05", "payment", "Multiple unrelated UPI IDs", "Multiple unrelated UPI IDs or accounts collected.", 18, "payment.multiple_unrelated_upis", "eq", True, "payment"),
    ("PAY-06", "payment", "Payment link redirects to unknown domain", "Payment link redirects to an unrelated domain.", 18, "payment.link_unknown_redirect", "eq", True, "payment"),
    ("PAY-07", "payment", "Unidentified gateway", "Payment gateway could not be identified.", 12, "payment.unidentified_gateway", "eq", True, "payment"),
    ("PAY-08", "payment", "Unauthorised gateway", "Payment gateway appears unauthorised or unlisted.", 22, "payment.unauthorised_gateway", "eq", True, "payment"),
    ("PAY-09", "payment", "Gateway/domain mismatch", "Gateway domain does not match merchant website.", 16, "payment.gateway_domain_mismatch", "eq", True, "payment"),
    ("PAY-10", "payment", "Payment page on suspicious domain", "Checkout hosted on another suspicious domain.", 20, "payment.suspicious_payment_domain", "eq", True, "payment"),
    ("PAY-11", "payment", "Crypto-only payment", "Accepts only cryptocurrency or hard-to-trace rail.", 20, "payment.crypto_only", "eq", True, "payment"),
    ("PAY-12", "payment", "Gift card requested", "Requests payment via gift cards.", 18, "payment.gift_card", "eq", True, "payment"),
    ("PAY-13", "payment", "QR with unidentified beneficiary", "QR code lacks identifiable merchant beneficiary.", 14, "payment.qr_unidentified", "eq", True, "payment"),
    ("PAY-14", "payment", "Method inconsistent with business", "Payment rail inconsistent with stated business.", 12, "payment.method_inconsistent", "eq", True, "payment"),
    ("PAY-15", "payment", "Repeatedly changing identifiers", "Payment IDs change repeatedly across complaints.", 16, "payment.changing_identifiers", "eq", True, "payment"),
    ("PAY-16", "payment", "Details only in image/text", "Payment details shared only via screenshot/text, not interface.", 14, "payment.text_or_image_only", "eq", True, "payment"),
    # Intelligence
    ("INT-01", "intelligence", "Previous NCRP complaints", "Linked to 2 or more NCRP complaints.", 20, "intelligence.complaint_count", "gte", 2, "extraction"),
    ("INT-02", "intelligence", "Internal intelligence report", "Referenced in prior internal cybercrime reports.", 18, "intelligence.internal_report", "eq", True, "correlation"),
    ("INT-03", "intelligence", "Blocking/takedown history", "Previously blocked or issued takedown notice.", 22, "intelligence.prior_blocking", "eq", True, "blacklist"),
    ("INT-04", "intelligence", "Links to blacklisted infra", "Connected to blacklisted domains or malicious hosting.", 20, "intelligence.linked_blacklisted", "eq", True, "infra_correlation"),
    ("INT-05", "intelligence", "Similarity to known fraud site", "High similarity candidate to known fraudulent website.", 16, "correlation.similar_known_fraud", "eq", True, "correlation"),
    ("INT-06", "intelligence", "Reused payment identifiers", "Payment ID reused across multiple domains or cases.", 20, "intelligence.reused_payment_id", "eq", True, "extraction"),
]

SEED_CATEGORIES = [
    ("fraud_type", "phishing", "Phishing"),
    ("fraud_type", "fake", "Fake"),
    ("fraud_type", "impersonation", "Impersonation"),
    ("fraud_type", "fake_government", "Fake Government"),
    ("fraud_type", "fake_banking_financial", "Fake Banking / Financial"),
    ("fraud_type", "fake_investment_trading", "Fake Investment / Trading"),
    ("fraud_type", "fake_loan", "Fake Loan"),
    ("fraud_type", "fake_job", "Fake Job"),
    ("fraud_type", "fake_ecommerce", "Fake E-Commerce"),
    ("fraud_type", "fake_customer_care", "Fake Customer Care"),
    ("fraud_type", "fake_service_provider", "Fake Service Provider"),
    ("fraud_type", "fake_social_login", "Fake Social / Login Page"),
    ("fraud_type", "malware_download", "Malware Download"),
    ("fraud_type", "scam_landing_page", "Scam Landing Page"),
    ("fraud_type", "gambling_betting", "Gambling / Betting"),
    ("fraud_type", "illegal_content", "Illegal Content"),
    ("fraud_type", "fraudulent_payment", "Fraudulent Payment"),
    ("fraud_type", "crypto_scam", "Crypto Scam"),
    ("fraud_type", "other_cyber_fraud", "Other Cyber Fraud"),
    ("fraud_type", "suspicious_undetermined", "Suspicious – Undetermined"),
    ("fraud_type", "benign", "Benign"),
    ("website_type", "ecommerce", "E-Commerce"),
    ("website_type", "investment_portal", "Investment Portal"),
    ("website_type", "banking_login", "Banking / Login Portal"),
    ("website_type", "social_profile", "Social Profile"),
    ("website_type", "government_portal", "Government Portal"),
    ("website_type", "landing_page", "Landing Page"),
    ("website_type", "unknown", "Unknown"),
]


def seed_intelligence_defaults(db: Session) -> None:
    for code, grp, name, desc, wt, fpath, op, exp, req in SEED_RULES:
        if not db.query(RuleDefinition).filter(RuleDefinition.rule_code == code).first():
            db.add(
                RuleDefinition(
                    rule_code=code,
                    group_name=grp,
                    name=name,
                    description=desc,
                    weight=float(wt),
                    field_path=fpath,
                    operator=op,
                    expected_value_json=json.dumps(exp),
                    required_check=req,
                    is_active=True,
                    version=1,
                )
            )

    for ctype, code, label in SEED_CATEGORIES:
        if not db.query(FraudCategory).filter(FraudCategory.code == code).first():
            db.add(FraudCategory(category_type=ctype, code=code, label=label, is_active=True, version=1))

    if not db.query(NoticeTemplate).first():
        db.add(
            NoticeTemplate(
                category_code="default",
                title="Draft Notice under Section 79(3)(b) IT Act, 2000 (FOR LEGAL REVIEW)",
                legal_basis="Information Technology Act, 2000 & IT (Intermediary Guidelines and Digital Media Ethics Code) Rules, 2021",
                statutory_provision="Section 79(3)(b) IT Act, 2000",
                body_template=(
                    "DRAFT — FOR LEGAL REVIEW ONLY. DO NOT SEND AUTOMATICALLY.\n\n"
                    "To: The Grievance Officer / Intermediary\n"
                    "Subject: Notice under Section 79(3)(b) of the Information Technology Act, 2000\n\n"
                    "You are notified that the following URL/handle has been verified by an authorised officer "
                    "as facilitating unlawful activity:\n"
                    "  Target: {target_url_or_handle}\n"
                    "  Unlawful Act: {unlawful_act}\n"
                    "  Case Reference: {case_ref}\n"
                    "  Evidence References: {evidence_refs}\n\n"
                    "Signatory (DIG rank or above): {signatory_name} ({signatory_rank})\n"
                ),
                version=1,
                for_legal_review=True,
                is_active=True,
            )
        )

    src = db.query(BlacklistSource).filter(BlacklistSource.name == "Internal Demo Blocklist (Synthetic)").first()
    if not src:
        src = BlacklistSource(
            name="Internal Demo Blocklist (Synthetic)",
            source_type="local_demo",
            reliability="High",
            data_date="2026-12-20",
            config_json='{"note": "Synthetic demo blacklist source for hackathon prototype"}',
            is_active=True,
            version=1,
        )
        db.add(src)
        db.flush()
        for val, reason, cnt in [
            ("quick-wealth-vip.test", "Previously flagged fake investment portal (synthetic demo)", 6),
            ("secure-kyc-bank.test", "Previously flagged phishing login page (synthetic demo)", 9),
        ]:
            db.add(
                BlacklistEntry(
                    source_id=src.id,
                    indicator_type="domain",
                    indicator_value=val,
                    reason=reason,
                    earlier_complaints=cnt,
                    earlier_blocking="Demo prior action",
                    related_domains_json="[]",
                    data_date="2026-12-20",
                )
            )
    db.flush()
