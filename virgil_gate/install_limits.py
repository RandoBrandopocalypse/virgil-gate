"""Size and time limits for the install gate. Exceeding one is a block, not a pass."""
from __future__ import annotations

MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_TREE_BYTES = 32 * 1024 * 1024
MAX_FILES = 500
MAX_MEMBER_BYTES = 8 * 1024 * 1024
MAX_COMMAND_CHARS = 16 * 1024
MAX_EXCERPT = 200
MAX_FINDINGS = 40
MAX_PATH_CHARS = 180
MAX_LIST_ITEMS = 30
DEFAULT_TIMEOUT_S = 5
MIN_TIMEOUT_S = 1
MAX_TIMEOUT_S = 30
DEFAULT_TTL_S = 24 * 60 * 60
MIN_TTL_S = 60
MAX_TTL_S = 7 * 24 * 60 * 60
CLOCK_SKEW_S = 300
MIN_KEY_BYTES = 16
RECEIPT_MAC_PREFIX = b"virgil-gate-install-receipt-v1\x00"
OUTPUT_CAP = 256 * 1024
RECEIPT_VERSION = "virgil_gate.install_receipt/1"
OBS_VERSION = "virgil_gate.sandbox_observation/1"
MANIFEST_VERSION = "virgil_gate.skill_manifest/1"
SIG_ALG = "HMAC-SHA256"
