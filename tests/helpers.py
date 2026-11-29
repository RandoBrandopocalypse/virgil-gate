import copy
import json
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from action_gate.canonical import parse_aware_utc  # noqa: E402
from action_gate.fixtures import FIXTURE_AS_OF, TEST_ONLY_DUMMY_HMAC_KEY, all_fixtures  # noqa: E402

FIXTURE_DIR = ROOT / "fixtures" / "contractor-quote"
AS_OF: datetime = parse_aware_utc(FIXTURE_AS_OF)
KEY = TEST_ONLY_DUMMY_HMAC_KEY  # TEST-ONLY dummy key, not a secret


def fx(name: str) -> dict:
    return copy.deepcopy(json.loads((FIXTURE_DIR / name).read_text(encoding="utf-8")))
