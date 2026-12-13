import test from 'node:test';
import assert from 'node:assert/strict';
import { periodFor, remainingAt, ringFraction, ringDash, isUrgent, formatTotp } from '../lib/totp.js';

test('period guess', () => {
  assert.equal(periodFor(12), 30);
  assert.equal(periodFor(30), 30);
  assert.equal(periodFor(45), 60);
});

test('remainingAt counts down from the reported value', () => {
  assert.equal(remainingAt(20, 1000, 1000), 20);
  assert.equal(remainingAt(20, 1000, 1999), 20);
  assert.equal(remainingAt(20, 1000, 2000), 19);
  assert.equal(remainingAt(20, 1000, 25000), 0);
});

test('ring fraction and dash', () => {
  assert.equal(ringFraction(15, 30), 0.5);
  assert.equal(ringFraction(40, 30), 1);
  assert.equal(ringFraction(-1, 30), 0);
  assert.equal(ringFraction(5, 0), 0);
  const { circumference, offset } = ringDash(0.25, 10);
  assert.ok(Math.abs(circumference - 2 * Math.PI * 10) < 1e-9);
  assert.ok(Math.abs(offset - circumference * 0.75) < 1e-9);
  assert.equal(ringDash(1, 10).offset, 0);
});

test('urgency and code formatting', () => {
  assert.equal(isUrgent(5), true);
  assert.equal(isUrgent(6), false);
  assert.equal(formatTotp('123456'), '123 456');
  assert.equal(formatTotp('12345678'), '1234 5678');
  assert.equal(formatTotp('12345'), '12345');
});
