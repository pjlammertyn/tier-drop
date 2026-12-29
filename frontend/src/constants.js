export const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024; // 10 MB raw file limit
export const FILE_RATE_LIMIT_MS = 20 * 1000;         // 1 file per 20 seconds
export const FILE_TTL_MS = 5 * 60 * 1000;            // Ephemeral shared files disappear after 5 minutes
export const FILE_REPLAY_WINDOW_MS = 5 * 60 * 1000;  // Tolerate moderate clock skew up to 5 minutes
export const TEXT_REPLAY_WINDOW_MS = 5 * 60 * 1000;  // Reject replayed/stale text snapshots outside 5 minutes
export const MIN_PASSWORD_LENGTH = 12;
export const MAX_SHARED_FILES = 20;
export const MAX_SEEN_FILE_IDS = 500;
export const MAX_SEEN_TEXT_IDS = 1000;
export const MAX_TRACKED_SENDERS = 128;
export const MAX_TEXT_BODY_BYTES = 256 * 1024;
export const MAX_FILE_BODY_BYTES = 20 * 1024 * 1024;
export const MAX_LAMPORT_JUMP = 10000;
export const MAX_LAMPORT_VALUE = 1_000_000_000;
export const LIVENESS_TIMEOUT_MS = 4000;
export const MAX_PENDING_LIVENESS = 32;
export const MAX_SEEN_PING_NONCES = 256;

export const ROOM_NAME_RE = /^[a-zA-Z0-9_\-]{8,64}$/;
export const SAFE_DATA_URL_HEADER_RE = /^data:[a-zA-Z0-9.+/-]{1,127};base64$/;
export const SAFE_TOKEN_CLASS_RE = /^[a-zA-Z0-9_-]{1,64}$/;
// Unicode BiDi overrides/isolates/marks (Trojan Source), zero-width non-joiner/space, BOM, word joiner, soft hyphen, and Tag chars (U+E0000-U+E007F).
// U+200D (ZWJ) is validated contextually so emoji sequences remain intact.
export const DANGEROUS_INVISIBLE_RE = /[\u00AD\u061C\u200B\u200C\u200E\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/gu;
// Filenames never need ZWJ; strip all invisible/BiDi/tag characters unconditionally.
export const DANGEROUS_FILENAME_INVISIBLE_RE = /[\u00AD\u061C\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/gu;
export const MAX_FILE_INSPECT_BYTES = 4 * 1024 * 1024;
