/**
 * Authenticated streaming SSE client using fetch() so X-Room-Id and
 * X-Room-Auth can be sent in request headers instead of URL query strings.
 */
export function openAuthenticatedSSE({
  url,
  roomId,
  roomAuthToken,
  onOpen,
  onMessage,
  onStatus,
  onFatalError,
  fetchImpl = fetch,
  initialBackoffMs = 1000,
  maxBackoffMs = 15000,
  maxBufferChars = 24 * 1024 * 1024
}) {
  let closed = false;
  let controller = null;
  let reconnectTimer = null;
  let backoffMs = initialBackoffMs;

  const scheduleReconnect = () => {
    if (closed || reconnectTimer) return;
    const delay = backoffMs;
    backoffMs = Math.min(backoffMs * 2, maxBackoffMs);
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (!closed) connect();
    }, delay);
  };

  const dispatchEventBlock = async (block) => {
    if (!block) return;
    const dataLines = [];
    for (const line of block.split(/\r?\n/)) {
      if (!line || line.startsWith(':')) continue;
      if (line.startsWith('data:')) {
        const value = line.slice(5);
        dataLines.push(value.startsWith(' ') ? value.slice(1) : value);
      }
    }
    if (dataLines.length === 0) return;
    const payload = dataLines.join('\n');
    try {
      await onMessage?.(payload);
    } catch (_) {
      // Handler errors should not tear down the SSE stream.
    }
  };

  const connect = async () => {
    if (closed) return;
    controller = new AbortController();
    const currentController = controller;
    let reader = null;

    try {
      const res = await fetchImpl(url, {
        method: 'GET',
        headers: {
          Accept: 'text/event-stream',
          'X-Room-Id': roomId,
          'X-Room-Auth': roomAuthToken
        },
        cache: 'no-store',
        signal: currentController.signal
      });

      if (closed || currentController.signal.aborted) return;

      if (!res.ok) {
        if (res.status === 400 || res.status === 403) {
          closed = true;
          onFatalError?.(res.status);
          return;
        }
        onStatus?.('Reconnecting...', res.status);
        scheduleReconnect();
        return;
      }

      if (!res.body || typeof res.body.getReader !== 'function') {
        onStatus?.('Reconnecting...');
        scheduleReconnect();
        return;
      }

      backoffMs = initialBackoffMs;
      onOpen?.();

      reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (!closed && !currentController.signal.aborted) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value) {
          buffer += decoder.decode(value, { stream: true });
          if (buffer.length > maxBufferChars) {
            throw new Error('SSE stream buffer exceeded limit');
          }
          const parts = buffer.split(/\r?\n\r?\n/);
          buffer = parts.pop() || '';
          for (const block of parts) {
            await dispatchEventBlock(block);
          }
        }
      }

      buffer += decoder.decode();
      if (buffer.trim() && !closed && !currentController.signal.aborted) {
        await dispatchEventBlock(buffer);
      }

      if (!closed) {
        onStatus?.('Reconnecting...');
        scheduleReconnect();
      }
    } catch (err) {
      if (closed || currentController.signal.aborted) return;
      onStatus?.('Reconnecting...');
      scheduleReconnect();
    } finally {
      if (reader) {
        try {
          reader.releaseLock();
        } catch (_) {}
      }
      if (controller === currentController) {
        controller = null;
      }
    }
  };

  connect();

  return {
    close() {
      closed = true;
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (controller) {
        try {
          controller.abort();
        } catch (_) {}
        controller = null;
      }
    }
  };
}
