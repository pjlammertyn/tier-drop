export const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024; // 10 MB raw file limit
export const FILE_RATE_LIMIT_MS = 20 * 1000;         // 1 file per 20 seconds
export const FILE_TTL_MS = 5 * 60 * 1000;            // Ephemeral shared files disappear after 5 minutes
export const FILE_REPLAY_WINDOW_MS = 60 * 1000;      // Reject replayed file-share frames outside 60s window
export const MIN_PASSWORD_LENGTH = 12;
export const MAX_SHARED_FILES = 20;
export const MAX_SEEN_FILE_IDS = 500;

export const ROOM_NAME_RE = /^[a-zA-Z0-9_\-]{8,64}$/;
export const SAFE_DATA_URL_HEADER_RE = /^data:[a-zA-Z0-9.+/-]{1,127};base64$/;
export const SAFE_TOKEN_CLASS_RE = /^[a-zA-Z0-9_-]{1,64}$/;
