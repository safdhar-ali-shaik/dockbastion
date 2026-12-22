from collections.abc import Iterable, Mapping


_SEVERITY_PENALTIES = {
    "CRITICAL": 40,
    "HIGH": 20,
    "MEDIUM": 8,
    "LOW": 2,
    "UNKNOWN": 1,
}


def calculate_image_health_score(
    findings: Iterable[Mapping[str, object]],
) -> int:
    penalty = sum(
        _SEVERITY_PENALTIES.get(
            str(finding.get("severity", "UNKNOWN")).upper(),
            _SEVERITY_PENALTIES["UNKNOWN"],
        )
        for finding in findings
    )
    return max(0, 100 - penalty)
