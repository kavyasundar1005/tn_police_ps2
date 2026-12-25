from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Domain(Base):
    __tablename__ = "domains"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_name: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    punycode_name: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    primary_status: Mapped[str] = mapped_column(String(64), default="New", nullable=False)
    is_social_profile: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class DomainStatus(Base):
    __tablename__ = "domain_statuses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(64), nullable=False)
    source: Mapped[str] = mapped_column(String(128), default="system", nullable=False)
    set_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    set_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class CorrelationMatch(Base):
    __tablename__ = "correlation_matches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_indicator_id: Mapped[int] = mapped_column(ForeignKey("indicators.id"), nullable=False, index=True)
    target_indicator_id: Mapped[int] = mapped_column(ForeignKey("indicators.id"), nullable=False, index=True)
    match_type: Mapped[str] = mapped_column(String(64), nullable=False)
    similarity_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    candidate_only: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class BlacklistSource(Base):
    __tablename__ = "blacklist_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    reliability: Mapped[str] = mapped_column(String(32), default="Unknown", nullable=False)
    data_date: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    config_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)


class BlacklistEntry(Base):
    __tablename__ = "blacklist_entries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("blacklist_sources.id"), nullable=False, index=True)
    indicator_type: Mapped[str] = mapped_column(String(32), nullable=False)
    indicator_value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    earlier_complaints: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    earlier_blocking: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    related_domains_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    data_date: Mapped[str] = mapped_column(String(64), default="", nullable=False)


class BlacklistMatch(Base):
    __tablename__ = "blacklist_matches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator_id: Mapped[int | None] = mapped_column(ForeignKey("indicators.id"), nullable=True, index=True)
    domain_id: Mapped[int | None] = mapped_column(ForeignKey("domains.id"), nullable=True, index=True)
    source_id: Mapped[int | None] = mapped_column(ForeignKey("blacklist_sources.id"), nullable=True)
    entry_id: Mapped[int | None] = mapped_column(ForeignKey("blacklist_entries.id"), nullable=True)
    result: Mapped[str] = mapped_column(String(64), default="Unknown", nullable=False)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class Capture(Base):
    __tablename__ = "captures"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator_id: Mapped[int | None] = mapped_column(ForeignKey("indicators.id"), nullable=True, index=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), nullable=False, index=True)
    profile: Mapped[str] = mapped_column(String(16), default="desktop", nullable=False)
    submitted_url: Mapped[str] = mapped_column(Text, nullable=False)
    final_url: Mapped[str] = mapped_column(Text, default="", nullable=False)
    redirect_chain_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    capture_status: Mapped[str] = mapped_column(String(64), default="Not run", nullable=False)
    failure_reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    page_title: Mapped[str] = mapped_column(Text, default="", nullable=False)
    extracted_text: Mapped[str] = mapped_column(Text, default="", nullable=False)
    html_path: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    screenshot_path: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    network_log_path: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    detected_forms_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    detected_contacts_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    suspicious_claims_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    hidden_instruction_flags_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class DomainIntelSnapshot(Base):
    __tablename__ = "domain_intel_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), nullable=False, index=True)
    live_check_status: Mapped[str] = mapped_column(String(32), default="Not run", nullable=False)
    registrar: Mapped[str] = mapped_column(String(255), default="Unknown", nullable=False)
    registration_details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_date: Mapped[str] = mapped_column(String(64), default="Unknown", nullable=False)
    expiry_date: Mapped[str] = mapped_column(String(64), default="Unknown", nullable=False)
    domain_status_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    abuse_email: Mapped[str] = mapped_column(String(255), default="Unknown", nullable=False)
    legal_contact_email: Mapped[str] = mapped_column(String(255), default="Unknown", nullable=False)
    dns_records_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    nameservers_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    mx_records_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    ip_addresses_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    hosting_provider: Mapped[str] = mapped_column(String(255), default="Unknown", nullable=False)
    asn: Mapped[str] = mapped_column(String(64), default="Unknown", nullable=False)
    is_cdn_proxy: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    tls_cert_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    historical_dns_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class InfraEdge(Base):
    __tablename__ = "infra_edges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_node_type: Mapped[str] = mapped_column(String(64), nullable=False)
    source_node_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    target_node_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_node_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    edge_type: Mapped[str] = mapped_column(String(64), nullable=False)
    edge_date: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    excluded_shared_cdn: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    evidence_ref: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)


class RuleDefinition(Base):
    __tablename__ = "rule_definitions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    group_name: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    weight: Mapped[float] = mapped_column(Float, nullable=False)
    field_path: Mapped[str] = mapped_column(String(255), nullable=False)
    operator: Mapped[str] = mapped_column(String(64), nullable=False)
    expected_value_json: Mapped[str] = mapped_column(Text, default="true", nullable=False)
    required_check: Mapped[str] = mapped_column(String(128), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class RiskScore(Base):
    __tablename__ = "risk_scores"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), nullable=False, index=True)
    capture_id: Mapped[int | None] = mapped_column(ForeignKey("captures.id"), nullable=True)
    applicable_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    triggered_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    red_flag_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    applicable_weight: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    triggered_weight: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    weighted_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    payment_risk_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_level: Mapped[str | None] = mapped_column(String(32), nullable=True)
    insufficient_data: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    blacklist_floor_applied: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    rule_results_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    rule_version_snapshot: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    computed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class FraudCategory(Base):
    __tablename__ = "fraud_categories"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    category_type: Mapped[str] = mapped_column(String(32), nullable=False)  # website_type, fraud_type
    code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    label: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)


class Classification(Base):
    __tablename__ = "classifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(16), nullable=False)  # ai, officer
    website_type_code: Mapped[str] = mapped_column(String(64), default="unknown", nullable=False)
    fraud_type_code: Mapped[str] = mapped_column(String(64), default="suspicious_undetermined", nullable=False)
    reasons_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    evidence_refs_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    model_name: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    model_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class Review(Base):
    __tablename__ = "reviews"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), unique=True, nullable=False)
    reviewer_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    decision: Mapped[str] = mapped_column(String(64), default="Pending", nullable=False)
    officer_website_type: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    officer_fraud_type: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    action_recommended: Mapped[str] = mapped_column(String(64), default="Verify", nullable=False)
    remarks: Mapped[str] = mapped_column(Text, default="", nullable=False)
    flag_confirmations_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    supporting_evidence_refs_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ReviewHistory(Base):
    __tablename__ = "review_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    review_id: Mapped[int] = mapped_column(ForeignKey("reviews.id"), nullable=False, index=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), nullable=False, index=True)
    actor_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    snapshot_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class EvidenceItem(Base):
    __tablename__ = "evidence_items"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), nullable=False, index=True)
    capture_id: Mapped[int | None] = mapped_column(ForeignKey("captures.id"), nullable=True)
    item_type: Mapped[str] = mapped_column(String(64), nullable=False)
    storage_path: Mapped[str] = mapped_column(String(512), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    source_reference: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    last_integrity_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    integrity_status: Mapped[str] = mapped_column(String(32), default="Unchecked", nullable=False)


class EvidenceAccessLog(Base):
    __tablename__ = "evidence_access_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evidence_id: Mapped[int] = mapped_column(ForeignKey("evidence_items.id"), nullable=False, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    accessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class NoticeTemplate(Base):
    __tablename__ = "notice_templates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    category_code: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    legal_basis: Mapped[str] = mapped_column(Text, default="", nullable=False)
    statutory_provision: Mapped[str] = mapped_column(String(255), default="Section 79(3)(b) IT Act, 2000", nullable=False)
    body_template: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    for_legal_review: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class Notice(Base):
    __tablename__ = "notices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), nullable=False, index=True)
    review_id: Mapped[int] = mapped_column(ForeignKey("reviews.id"), nullable=False)
    template_id: Mapped[int] = mapped_column(ForeignKey("notice_templates.id"), nullable=False)
    template_version: Mapped[int] = mapped_column(Integer, nullable=False)
    unlawful_act: Mapped[str] = mapped_column(Text, default="", nullable=False)
    target_url_or_handle: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_refs_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    case_details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    officer_details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    signatory_name: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    signatory_rank: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    docx_path: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    pdf_path: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="draft", nullable=False)
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class AdminConfigEntry(Base):
    __tablename__ = "admin_config_entries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    config_key: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    value_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ExportLog(Base):
    __tablename__ = "export_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    export_format: Mapped[str] = mapped_column(String(16), nullable=False)
    filter_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    row_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    exported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
