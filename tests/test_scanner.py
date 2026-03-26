import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tooling.severity import score_to_severity


def test_severity_mapping() -> None:
    assert score_to_severity(9.5).label == "Critical"
    assert score_to_severity(7.1).label == "High"
    assert score_to_severity(4.5).label == "Medium"
    assert score_to_severity(1.0).label == "Low"
