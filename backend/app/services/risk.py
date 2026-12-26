"""Priority: a weighted score with a floor set by severity, always with its breakdown."""
CRITICALITY = {"tier_1": 1, "tier_2": 0.75, "tier_3": 0.5, "tier_4": 0.25}
DATA_RULES = {"R005", "R006", "R007", "R008", "R025", "R026", "R027", "R029", "R043", "R046"}


def score(true_rules, severity, f, days_overdue, os_level, weights):
    level = {
        "security": 0.5 * ("R024" in true_rules) + 0.5 * f["internet_facing"] + 0.5 * ("R003" in true_rules) + 0.25 * len(true_rules & {"R032", "R035", "R037", "R039"}),
        "os": os_level,
        "criticality": CRITICALITY.get(f["criticality"], 0.5),
        "coverage": len(true_rules & {"R021", "R022", "R023"}) / 3,
        "data": 0.5 * len(true_rules & DATA_RULES),
        "age": max(0, days_overdue) / 30,
    }
    parts = {k: round(weights[k] * min(1, v), 1) for k, v in level.items()}
    total = round(sum(parts.values()), 1)
    band = 1 if total >= 80 else 2 if total >= 60 else 3 if total >= 40 else 4
    top = f["criticality"] == "tier_1" or f["internet_facing"]
    floor = {"Critical": 1 if top else 2, "High": 2 if top else 3}.get(severity, 4)
    return dict(score=total, priority=f"P{min(band, floor)}", parts=parts, band=f"P{band}", floor=f"P{floor}" if floor < 4 else None)
