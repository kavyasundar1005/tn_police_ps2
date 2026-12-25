import json
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.db.models.intelligence import Domain, RiskScore, RuleDefinition

LEVEL_ORDER = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}


def _get_field_value(observations: Dict[str, Any], field_path: str) -> Any:
    curr: Any = observations
    for part in field_path.split("."):
        if isinstance(curr, dict) and part in curr:
            curr = curr[part]
        else:
            return None
    return curr


def evaluate_condition(actual: Any, operator: str, expected: Any) -> bool:
    if actual is None:
        return False
    op = operator.lower()
    if op == "eq":
        return actual == expected
    if op == "neq":
        return actual != expected
    if op == "gt":
        return float(actual) > float(expected)
    if op == "gte":
        return float(actual) >= float(expected)
    if op == "lt":
        return float(actual) < float(expected)
    if op == "lte":
        return float(actual) <= float(expected)
    if op == "in":
        return actual in (expected if isinstance(expected, list) else [expected])
    if op == "contains":
        return str(expected).lower() in str(actual).lower()
    if op == "truthy":
        return bool(actual)
    return False


def level_from_score(score: Optional[float]) -> Optional[str]:
    if score is None:
        return None
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def compute_deterministic_score(
    rules: List[Dict[str, Any]],
    observations: Dict[str, Any],
    checks_ran: Dict[str, bool],
    confirmed_blacklist: bool = False,
) -> Dict[str, Any]:
    """Deterministic scoring engine implementing every rule from the master prompt.

    - applicable = rules whose required_check ran
    - red_flag_pct = triggered_count / applicable_count * 100
    - weighted_score = sum(heaviest triggered weight per group) / applicable_weight * 100
    - payment_risk_pct = same weighted formula restricted to payment group
    - returns None when nothing is applicable
    - below 50% of total active weight checked -> insufficient_data = True
    - confirmed blacklist match -> minimum risk_level High
    """
    active_rules = [r for r in rules if r.get("is_active", True)]
    total_weight = sum(float(r["weight"]) for r in active_rules)

    # Max weight per group for applicable denominator (aligned with heaviest-rule-per-group weighting)
    applicable_rules: List[Dict[str, Any]] = []
    rule_results: List[Dict[str, Any]] = []
    group_max_applicable_weight: Dict[str, float] = {}
    group_heaviest_triggered: Dict[str, Dict[str, Any]] = {}

    for rule in active_rules:
        req_check = rule["required_check"]
        check_did_run = bool(checks_ran.get(req_check, False))
        expected = rule.get("expected_value")
        actual = _get_field_value(observations, rule["field_path"]) if check_did_run else None
        triggered = evaluate_condition(actual, rule["operator"], expected) if check_did_run else False

        result_entry = {
            "rule_code": rule["rule_code"],
            "group_name": rule["group_name"],
            "name": rule["name"],
            "weight": float(rule["weight"]),
            "required_check": req_check,
            "applicable": check_did_run,
            "triggered": triggered,
            "counted_in_weighted_score": False,
            "actual_value": actual,
            "reason": rule.get("description", ""),
        }
        rule_results.append(result_entry)

        if check_did_run:
            applicable_rules.append(rule)
            grp = rule["group_name"]
            w = float(rule["weight"])
            group_max_applicable_weight[grp] = max(group_max_applicable_weight.get(grp, 0.0), w)
            if triggered:
                prev = group_heaviest_triggered.get(grp)
                if prev is None or w > prev["weight"]:
                    group_heaviest_triggered[grp] = result_entry

    for grp, heaviest in group_heaviest_triggered.items():
        heaviest["counted_in_weighted_score"] = True

    applicable_count = len(applicable_rules)
    triggered_count = sum(1 for r in rule_results if r["applicable"] and r["triggered"])
    applicable_weight_sum = sum(float(r["weight"]) for r in applicable_rules)

    # Denominator uses sum of heaviest applicable rule weight per group when group-capping
    weighted_denom = sum(group_max_applicable_weight.values())
    weighted_num = sum(r["weight"] for r in group_heaviest_triggered.values())

    if applicable_count == 0:
        red_flag_pct = None
        weighted_score = None
        risk_level = None
    else:
        red_flag_pct = round((triggered_count / applicable_count) * 100.0, 2)
        weighted_score = round((weighted_num / weighted_denom) * 100.0, 2) if weighted_denom > 0 else 0.0
        risk_level = level_from_score(weighted_score)

    # Payment risk % (weighted formula over payment rules)
    pay_rules = [r for r in rule_results if r["group_name"] == "payment" and r["applicable"]]
    if not pay_rules:
        payment_risk_pct = None
    else:
        pay_denom = sum(r["weight"] for r in pay_rules)
        pay_num = sum(r["weight"] for r in pay_rules if r["triggered"])
        payment_risk_pct = round((pay_num / pay_denom) * 100.0, 2) if pay_denom > 0 else 0.0

    # Insufficient data: below 50% of total active rule weight checked
    insufficient_data = (total_weight > 0) and (applicable_weight_sum < 0.5 * total_weight)

    blacklist_floor_applied = False
    if confirmed_blacklist:
        if risk_level is None or LEVEL_ORDER.get(risk_level, 0) < LEVEL_ORDER["High"]:
            risk_level = "High"
            blacklist_floor_applied = True

    return {
        "applicable_count": applicable_count,
        "triggered_count": triggered_count,
        "red_flag_pct": red_flag_pct,
        "applicable_weight": round(applicable_weight_sum, 2),
        "triggered_weight": round(weighted_num, 2),
        "weighted_score": weighted_score,
        "payment_risk_pct": payment_risk_pct,
        "risk_level": risk_level,
        "insufficient_data": insufficient_data,
        "blacklist_floor_applied": blacklist_floor_applied,
        "rule_results": rule_results,
    }


def score_and_persist_domain(
    db: Session,
    domain: Domain,
    observations: Dict[str, Any],
    checks_ran: Dict[str, bool],
    confirmed_blacklist: bool = False,
    capture_id: int | None = None,
) -> RiskScore:
    db_rules = db.query(RuleDefinition).filter(RuleDefinition.is_active.is_(True)).all()
    rules = [
        {
            "rule_code": r.rule_code,
            "group_name": r.group_name,
            "name": r.name,
            "description": r.description,
            "weight": r.weight,
            "field_path": r.field_path,
            "operator": r.operator,
            "expected_value": json.loads(r.expected_value_json or "true"),
            "required_check": r.required_check,
            "is_active": r.is_active,
            "version": r.version,
        }
        for r in db_rules
    ]
    res = compute_deterministic_score(rules, observations, checks_ran, confirmed_blacklist=confirmed_blacklist)
    version_snapshot = {r["rule_code"]: r["version"] for r in rules}
    row = RiskScore(
        domain_id=domain.id,
        capture_id=capture_id,
        applicable_count=res["applicable_count"],
        triggered_count=res["triggered_count"],
        red_flag_pct=res["red_flag_pct"],
        applicable_weight=res["applicable_weight"],
        triggered_weight=res["triggered_weight"],
        weighted_score=res["weighted_score"],
        payment_risk_pct=res["payment_risk_pct"],
        risk_level=res["risk_level"],
        insufficient_data=res["insufficient_data"],
        blacklist_floor_applied=res["blacklist_floor_applied"],
        rule_results_json=json.dumps(res["rule_results"]),
        rule_version_snapshot=json.dumps(version_snapshot),
    )
    db.add(row)
    db.flush()
    return row
