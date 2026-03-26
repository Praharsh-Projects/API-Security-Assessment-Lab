from dataclasses import dataclass


@dataclass(frozen=True)
class Severity:
    label: str
    cvss: float


def score_to_severity(score: float) -> Severity:
    if score >= 9.0:
        return Severity("Critical", score)
    if score >= 7.0:
        return Severity("High", score)
    if score >= 4.0:
        return Severity("Medium", score)
    return Severity("Low", score)
