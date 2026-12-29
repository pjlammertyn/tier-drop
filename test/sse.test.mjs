import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { openAuthenticatedSSE } from '../frontend/src/sse.js';
import { createMockSSEResponse } from './helpers/env.mjs';

describe('sse.js', () => {
  it('sends X-Room-Id and X-Room-Auth headers, parses chunked multi-line data events, ignores pings, and aborts cleanly', async () => {
    const calls = [];
    const messages = [];
    let opened = 0;
    let streamHandle = null;

    const fetchImpl = async (url, init) => {
      calls.push({ url, init });
      streamHandle = createMockSSEResponse(init.signal);
      return streamHandle.response;
    };

    const client = openAuthenticatedSSE({
      url: '/api/events',
      roomId: 'room1234',
      roomAuthToken: 'secret-auth-token',
      fetchImpl,
      onOpen: () => { opened++; },
      onMessage: (data) => { messages.push(data); }
    });

    await new Promise((r) => setTimeout(r, 10));
    assert.equal(opened, 1);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, '/api/events');
    assert.equal(calls[0].init.headers['X-Room-Id'], 'room1234');
    assert.equal(calls[0].init.headers['X-Room-Auth'], 'secret-auth-token');
    assert.equal(calls[0].init.headers.Accept, 'text/event-stream');

    streamHandle.push(': ping\n\ndata: {"type":"connected"}\n\n');
    streamHandle.push('data: line1\n');
    streamHandle.push('data: line2\n\n');
    await new Promise((r) => setTimeout(r, 15));

    assert.deepEqual(messages, ['{"type":"connected"}', 'line1\nline2']);

    client.close();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(streamHandle.isAborted(), true);
  });

  it('stops retrying on fatal 403 and invokes onFatalError', async () => {
    let attempts = 0;
    let fatalCode = null;
    const client = openAuthenticatedSSE({
      url: '/api/events',
      roomId: 'room1234',
      roomAuthToken: 'wrong-token',
      initialBackoffMs: 10,
      fetchImpl: async () => {
        attempts++;
        return { ok: false, status: 403 };
      },
      onFatalError: (code) => { fatalCode = code; }
    });

    await new Promise((r) => setTimeout(r, 40));
    client.close();
    assert.equal(attempts, 1);
    assert.equal(fatalCode, 403);
  });

  it('reconnects with backoff after transient stream closure', async () => {
    let attempts = 0;
    let activeStream = null;
    const statuses = [];

    const client = openAuthenticatedSSE({
      url: '/api/events',
      roomId: 'room1234',
      roomAuthToken: 'secret-auth-token',
      initialBackoffMs: 15,
      maxBackoffMs: 60,
      fetchImpl: async (_url, init) => {
        attempts++;
        activeStream = createMockSSEResponse(init.signal);
        return activeStream.response;
      },
      onStatus: (s) => statuses.push(s)
    });

    await new Promise((r) => setTimeout(r, 10));
    assert.equal(attempts, 1);
    activeStream.end();

    await new Promise((r) => setTimeout(r, 40));
    client.close();
    assert.ok(attempts >= 2, `expected reconnect attempt, got ${attempts}`);
    assert.ok(statuses.includes('Reconnecting...'));
  });

  it('aborts and reconnects when an adversarial relay sends an oversized unterminated chunk', async () => {
    let attempts = 0;
    const messages = [];
    const statuses = [];
    let activeStream = null;

    const client = openAuthenticatedSSE({
      url: '/api/events',
      roomId: 'room1234',
      roomAuthToken: 'secret-auth-token',
      initialBackoffMs: 15,
      maxBackoffMs: 60,
      maxBufferChars: 64,
      fetchImpl: async (_url, init) => {
        attempts++;
        activeStream = createMockSSEResponse(init.signal);
        return activeStream.response;
      },
      onMessage: (m) => messages.push(m),
      onStatus: (s) => statuses.push(s)
    });

    await new Promise((r) => setTimeout(r, 10));
    activeStream.push('data: ' + 'x'.repeat(128));
    await new Promise((r) => setTimeout(r, 40));
    client.close();

    assert.equal(messages.length, 0);
    assert.ok(attempts >= 2, `expected reconnect after oversized buffer, got ${attempts}`);
    assert.ok(statuses.includes('Reconnecting...'));
  });
});
