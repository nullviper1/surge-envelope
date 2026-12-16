"""SARIF 2.1.0 findings with queue sizing evidence."""


def sarif(name, results):
    items = []
    for case, decision in results:
        details = {"risk": decision.risk_score}
        if decision.capacity:
            details["capacity"] = decision.capacity.model_dump()
        for hit in decision.rule_hits:
            items.append(
                {
                    "ruleId": hit.rule_id,
                    "level": "error",
                    "message": {"text": f"{case} | {hit.title} | {hit.reason}"},
                    "properties": details,
                }
            )
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": name}}, "results": items}]}
