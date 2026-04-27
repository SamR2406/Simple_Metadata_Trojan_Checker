WEIGHTS = {
    "critical": 40,
    "high": 25,
    "medium": 10,
    "low": 3,
    "info": 0,
}


def score_findings(findings: list[dict[str, str]]) -> dict[str, int | str]:
    score = min(100, sum(WEIGHTS.get(item.get("severity", "info"), 0) for item in findings))

    if score >= 70:
        risk = "critical"
    elif score >= 40:
        risk = "high"
    elif score >= 15:
        risk = "medium"
    elif score > 0:
        risk = "low"
    else:
        risk = "clean"

    return {"score": score, "risk": risk}
