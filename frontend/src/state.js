import { signal } from '@lit-labs/signals';

// Purge any legacy plaintext credentials stored in persistent localStorage or password in sessionStorage
export function purgeLegacyCredentials() {
  try {
    localStorage.removeItem('pd_room');
    localStorage.removeItem('pd_pass');
    sessionStorage.removeItem('pd_pass');
  } catch (_) {}
}

purgeLegacyCredentials();

function readInitialRoomName() {
  try {
    return sessionStorage.getItem('pd_room') || '';
  } catch (_) {
    return '';
  }
}

// Reactive State (password stays in memory only; room name is scoped to sessionStorage)
export const roomName = signal(readInitialRoomName());
export const roomPass = signal('');
export const isJoined = signal(false);
export const connStatus = signal('Disconnected');
export const sharedFiles = signal([]);
export const showPass = signal(false);
export const showJoinedPass = signal(false);
export const fileToast = signal(null);
export const statusToast = signal(null);
export const showStartupNotifPrompt = signal(false);
export const receiveOnlyMode = signal(false);
export const pendingRemoteUpdate = signal(null);
