import test from 'node:test';
import assert from 'node:assert/strict';
import { lib } from './helpers.mjs';

const { createNativeClient, disconnectError } = lib('queue.js');

function event() {
  const listeners = [];
  return { addListener: (f) => listeners.push(f), fire: (...a) => listeners.forEach((f) => f(...a)), listeners };
}

function fakePort() {
  const port = {
    sent: [],
    disconnected: false,
    onMessage: event(),
    onDisconnect: event(),
    postMessage(m) {
      if (port.disconnected) throw new Error('Attempting to use a disconnected port object');
      port.sent.push(m);
    },
    disconnect() {
      port.disconnected = true;
    },
  };
  return port;
}

function fakeTimers() {
  let next = 1;
  const timers = new Map();
  return {
    setTimer: (fn, ms) => {
      const id = next++;
      timers.set(id, { fn, ms });
      return id;
    },
    clearTimer: (id) => timers.delete(id),
    fireAll: () => {
      for (const [id, t] of [...timers]) {
        timers.delete(id);
        t.fn();
      }
    },
    get count() {
      return timers.size;
    },
  };
}

test('replies resolve requests in FIFO order over one port', async () => {
  const ports = [];
  const timers = fakeTimers();
  const client = createNativeClient({ connect: () => (ports.push(fakePort()), ports.at(-1)), ...timers });
  const a = client.send({ n: 1 });
  const b = client.send({ n: 2 });
  assert.equal(ports.length, 1);
  assert.deepEqual(ports[0].sent, [{ n: 1 }, { n: 2 }]);
  assert.equal(client.pendingCount, 2);
  ports[0].onMessage.fire({ r: 'first' });
  ports[0].onMessage.fire({ r: 'second' });
  assert.deepEqual(await a, { r: 'first' });
  assert.deepEqual(await b, { r: 'second' });
  assert.equal(client.pendingCount, 0);
  assert.equal(timers.count, 0); // timeouts cleared
  // An unsolicited message is ignored.
  ports[0].onMessage.fire({ r: 'stray' });
  const c = client.send({ n: 3 });
  ports[0].onMessage.fire({ r: 'third' });
  assert.deepEqual(await c, { r: 'third' });
});

test('disconnect rejects pending requests and the next request reconnects', async () => {
  const ports = [];
  let lastError;
  const client = createNativeClient({
    connect: () => (ports.push(fakePort()), ports.at(-1)),
    lastError: () => lastError,
    ...fakeTimers(),
  });
  const a = client.send({ n: 1 });
  const b = client.send({ n: 2 });
  lastError = { message: 'Native host has exited.' };
  ports[0].onDisconnect.fire(ports[0]);
  await assert.rejects(a, (e) => e.code === 'unavailable');
  await assert.rejects(b, (e) => e.code === 'unavailable');
  assert.equal(client.connected, false);
  const c = client.send({ n: 3 });
  assert.equal(ports.length, 2);
  ports[1].onMessage.fire({ ok: true });
  assert.deepEqual(await c, { ok: true });
});

test('missing native host is reported as host_missing', async () => {
  const ports = [];
  const client = createNativeClient({
    connect: () => (ports.push(fakePort()), ports.at(-1)),
    lastError: () => ({ message: 'Specified native messaging host not found.' }),
    ...fakeTimers(),
  });
  const a = client.send({ op: 'hello' });
  ports[0].onDisconnect.fire();
  await assert.rejects(a, (e) => e.code === 'host_missing');
  assert.equal(disconnectError('Access to the specified native messaging host is forbidden.').code, 'host_missing');
  assert.equal(disconnectError(undefined).code, 'unavailable');
});

test('timeout drops the port and fails everything pending', async () => {
  const ports = [];
  const timers = fakeTimers();
  const client = createNativeClient({ connect: () => (ports.push(fakePort()), ports.at(-1)), timeoutMs: 5, ...timers });
  const a = client.send({ n: 1 });
  const b = client.send({ n: 2 });
  timers.fireAll();
  await assert.rejects(a, (e) => e.code === 'unavailable');
  await assert.rejects(b, (e) => e.code === 'unavailable');
  assert.ok(ports[0].disconnected);
  // A late reply on the old port can't be mistaken for an answer to a new request.
  const c = client.send({ n: 3 });
  ports[0].onMessage.fire({ late: true });
  assert.equal(ports.length, 2);
  ports[1].onMessage.fire({ fresh: true });
  assert.deepEqual(await c, { fresh: true });
});

test('connect or postMessage throwing rejects instead of hanging', async () => {
  const broken = createNativeClient({
    connect: () => {
      throw new Error('Specified native messaging host not found.');
    },
    ...fakeTimers(),
  });
  await assert.rejects(broken.send({}), (e) => e.code === 'host_missing');

  const port = fakePort();
  port.disconnected = true;
  const client = createNativeClient({ connect: () => port, ...fakeTimers() });
  await assert.rejects(client.send({}), (e) => e.code === 'unavailable');
  assert.equal(client.pendingCount, 0);
});
