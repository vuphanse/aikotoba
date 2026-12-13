import test from 'node:test';
import assert from 'node:assert/strict';
import { checkAccelerator, parseSettingsForm, prettyAccelerator } from '../lib/settings.js';

test('accelerator checks', () => {
  assert.equal(checkAccelerator('CommandOrControl+Shift+Space'), null);
  assert.equal(checkAccelerator('Alt+K'), null);
  assert.equal(checkAccelerator('Super+F5'), null);
  assert.equal(checkAccelerator('CmdOrCtrl+Shift+KeyP'), null);
  assert.ok(checkAccelerator(''));
  assert.ok(checkAccelerator('Space'));
  assert.ok(checkAccelerator('Hyper+Space'));
  assert.ok(checkAccelerator('Shift+'));
  assert.ok(checkAccelerator('Shift+Banana'));
  assert.ok(checkAccelerator('Shift+Alt'));
});

test('settings form parsing', () => {
  assert.deepEqual(parseSettingsForm({ autoLockMinutes: '10', clipboardClearSeconds: '30', hotkey: ' Alt+Space ', lockOnSleep: true }), {
    settings: { auto_lock_minutes: 10, clipboard_clear_seconds: 30, hotkey: 'Alt+Space', lock_on_sleep: true },
  });
  assert.equal(parseSettingsForm({ autoLockMinutes: '0', clipboardClearSeconds: '0', hotkey: 'Alt+Space' }).settings.auto_lock_minutes, 0);
  assert.equal(parseSettingsForm({ autoLockMinutes: '-1', clipboardClearSeconds: '30', hotkey: 'Alt+Space' }).field, 'autoLockMinutes');
  assert.equal(parseSettingsForm({ autoLockMinutes: '5', clipboardClearSeconds: '2.5', hotkey: 'Alt+Space' }).field, 'clipboardClearSeconds');
  assert.equal(parseSettingsForm({ autoLockMinutes: '5', clipboardClearSeconds: '5', hotkey: 'Space' }).field, 'hotkey');
});

test('pretty accelerator', () => {
  assert.equal(prettyAccelerator('CommandOrControl+Shift+Space'), '⌘⇧Space');
  assert.equal(prettyAccelerator('Alt+k'), '⌥K');
});
