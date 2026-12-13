import test from 'node:test';
import assert from 'node:assert/strict';
import { comboOf, searchAction, detailsAction, globalAction, moveIndex, caretAtEnd } from '../lib/keys.js';

const k = (key, mods = {}) => ({ key, ...mods });

test('comboOf builds combo strings', () => {
  assert.equal(comboOf(k('ArrowDown')), 'ArrowDown');
  assert.equal(comboOf(k('Enter', { shiftKey: true })), 'Shift+Enter');
  assert.equal(comboOf(k('t', { metaKey: true })), 'Mod+T');
  assert.equal(comboOf(k('o', { ctrlKey: true })), 'Mod+O');
  assert.equal(comboOf(k(',', { metaKey: true })), 'Mod+,');
  assert.equal(comboOf(k('<', { shiftKey: true })), '<');
  assert.equal(comboOf(k('Esc')), 'Escape');
  assert.equal(comboOf(k('Meta', { metaKey: true })), '');
  assert.equal(comboOf(k('Shift', { shiftKey: true })), '');
  assert.equal(comboOf(null), '');
});

test('search keys', () => {
  assert.equal(searchAction('ArrowDown'), 'down');
  assert.equal(searchAction('ArrowUp'), 'up');
  assert.equal(searchAction('Enter'), 'copy-password');
  assert.equal(searchAction('Shift+Enter'), 'copy-username');
  assert.equal(searchAction('Mod+T'), 'copy-totp');
  assert.equal(searchAction('Mod+O'), 'open-url');
  assert.equal(searchAction('Mod+I'), 'details');
  assert.equal(searchAction('ArrowRight'), 'details');
  assert.equal(searchAction('Escape'), 'escape');
  assert.equal(searchAction('A'), null);
});

test('details and global keys', () => {
  assert.equal(detailsAction('Escape'), 'back');
  assert.equal(detailsAction('ArrowLeft'), 'back');
  assert.equal(detailsAction('Mod+E'), 'edit');
  assert.equal(globalAction('Mod+L'), 'lock');
  assert.equal(globalAction('Mod+,'), 'settings');
  assert.equal(globalAction('Mod+N'), 'add');
  assert.equal(globalAction('Mod+G'), 'generator');
  assert.equal(globalAction('Mod+Z'), null);
});

test('moveIndex clamps and handles empty lists', () => {
  assert.equal(moveIndex(0, 1, 0), -1);
  assert.equal(moveIndex(-1, 1, 3), 0);
  assert.equal(moveIndex(-1, -1, 3), 2);
  assert.equal(moveIndex(0, 1, 3), 1);
  assert.equal(moveIndex(2, 1, 3), 2);
  assert.equal(moveIndex(0, -1, 3), 0);
  assert.equal(moveIndex(1, 6, 3), 2);
  assert.equal(moveIndex(2, -6, 3), 0);
});

test('caretAtEnd', () => {
  assert.equal(caretAtEnd({ value: 'abc', selectionStart: 3, selectionEnd: 3 }), true);
  assert.equal(caretAtEnd({ value: 'abc', selectionStart: 1, selectionEnd: 1 }), false);
  assert.equal(caretAtEnd({ value: 'abc', selectionStart: 0, selectionEnd: 3 }), false);
  assert.equal(caretAtEnd({ value: '', selectionStart: 0, selectionEnd: 0 }), true);
});
