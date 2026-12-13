import test from 'node:test';
import assert from 'node:assert/strict';
import { lib, field } from './helpers.mjs';

const D = lib('detect.js');

test('plain login form: username before password', () => {
  const user = field({ name: 'login', id: 'login_field' });
  const pass = field({ type: 'password', name: 'password' });
  const form = D.classifyForm([field({ type: 'search', name: 'q' }), user, pass]);
  assert.equal(form.kind, 'login');
  assert.equal(form.username, user);
  assert.equal(form.currentPassword, pass);
  assert.deepEqual(form.newPasswords, []);
  assert.equal(D.fieldRole(user, form), 'username');
  assert.equal(D.fieldRole(pass, form), 'password');
});

test('username field picked by autocomplete, type=email and hints', () => {
  const pw = field({ type: 'password' });
  assert.equal(D.usernameScore(field({ autocomplete: 'username' })), 2);
  assert.equal(D.usernameScore(field({ type: 'email' })), 2);
  assert.equal(D.usernameScore(field({ name: 'user_name' })), 1);
  assert.equal(D.usernameScore(field({ placeholder: 'Email address' })), 1);
  assert.equal(D.usernameScore(field({ name: 'first_name' })), 0);
  assert.equal(D.usernameScore(field({ name: 'search' })), 0);
  assert.equal(D.usernameScore(field({ name: 'account', autocomplete: 'cc-number' })), 0);
  assert.equal(D.usernameScore(field({ type: 'checkbox', name: 'remember_user' })), 0);
  // Closest best candidate before the password wins.
  const name = field({ name: 'nickname' });
  const email = field({ type: 'email', name: 'email' });
  assert.equal(D.pickUsernameField([name, email, pw], pw), email);
  // Invisible fields don't count.
  const hidden = field({ autocomplete: 'username', visible: false });
  const shown = field({ name: 'login' });
  assert.equal(D.pickUsernameField([shown, hidden, pw], pw), shown);
  // A sure username after the password (rare layouts) is used when none is before it.
  const after = field({ autocomplete: 'username' });
  assert.equal(D.pickUsernameField([pw, after], pw), after);
  assert.equal(D.pickUsernameField([pw, field({ name: 'login' })], pw), null);
});

test('username-first login step', () => {
  const email = field({ type: 'email', autocomplete: 'username' });
  const form = D.classifyForm([email]);
  assert.equal(form.kind, 'username');
  assert.equal(form.username, email);
  assert.equal(D.classifyForm([field({ name: 'comment' })]).kind, null);
});

test('signup detection', () => {
  const email = field({ type: 'email' });
  const p1 = field({ type: 'password', name: 'password' });
  const p2 = field({ type: 'password', name: 'password_confirm' });
  let form = D.classifyForm([email, p1, p2]);
  assert.equal(form.kind, 'signup');
  assert.deepEqual(form.newPasswords, [p1, p2]);
  assert.equal(form.username, email);
  assert.equal(form.currentPassword, null);
  assert.ok(D.wantsNewPassword(p1, form) && D.wantsNewPassword(p2, form));

  const single = field({ type: 'password', autocomplete: 'new-password' });
  form = D.classifyForm([field({ autocomplete: 'username' }), single]);
  assert.equal(form.kind, 'signup');
  assert.deepEqual(form.newPasswords, [single]);

  form = D.classifyForm([field({ name: 'email' }), field({ type: 'password' })], 'signup-form /users/register');
  assert.equal(form.kind, 'signup');

  form = D.classifyForm([field({ name: 'email' }), field({ type: 'password', id: 'pw' })], 'login-form /session');
  assert.equal(form.kind, 'login');
  assert.equal(D.wantsNewPassword(form.currentPassword, form), false);
});

test('password change detection', () => {
  const cur = field({ type: 'password', autocomplete: 'current-password' });
  const next = field({ type: 'password', autocomplete: 'new-password' });
  const again = field({ type: 'password', name: 'confirm_password' });
  let form = D.classifyForm([cur, next, again]);
  assert.equal(form.kind, 'change');
  assert.equal(form.currentPassword, cur);
  assert.deepEqual(form.newPasswords, [next, again]);
  assert.equal(D.wantsNewPassword(cur, form), false);

  // Three unlabeled password fields: first is the current one.
  const a = field({ type: 'password' });
  const b = field({ type: 'password' });
  const c = field({ type: 'password' });
  form = D.classifyForm([a, b, c]);
  assert.equal(form.kind, 'change');
  assert.equal(form.currentPassword, a);
  assert.deepEqual(form.newPasswords, [b, c]);

  form = D.classifyForm([field({ type: 'password', name: 'old_password' }), field({ type: 'password', name: 'new_password' })]);
  assert.equal(form.kind, 'change');
});

test('OTP detection', () => {
  assert.ok(D.isOtpField(field({ autocomplete: 'one-time-code' })));
  assert.ok(D.isOtpField(field({ name: 'totp' })));
  assert.ok(D.isOtpField(field({ id: 'otp-input', type: 'tel' })));
  assert.ok(D.isOtpField(field({ name: 'code', inputMode: 'numeric', maxLength: 6 })));
  assert.ok(D.isOtpField(field({ name: 'code', type: 'tel', maxLength: 8 })));
  assert.equal(D.isOtpField(field({ name: 'code' })), false); // no numeric hint
  assert.equal(D.isOtpField(field({ name: 'code', inputMode: 'numeric', maxLength: 5 })), false);
  assert.equal(D.isOtpField(field({ name: 'promo_code', inputMode: 'numeric', maxLength: 6 })), false);
  assert.equal(D.isOtpField(field({ name: 'zip_code', inputMode: 'numeric', maxLength: 6 })), false);
  assert.equal(D.isOtpField(field({ type: 'email', name: 'otp_email' })), false);
  assert.equal(D.isOtpField(field({ type: 'password', name: 'otp' })), false);
  assert.ok(D.isOtpField(field({ type: 'password', autocomplete: 'one-time-code' })));

  const otp = field({ autocomplete: 'one-time-code', inputMode: 'numeric' });
  let form = D.classifyForm([otp]);
  assert.equal(form.kind, 'otp');
  assert.equal(form.otp, otp);
  assert.equal(D.fieldRole(otp, form), 'otp');
  // An OTP field next to a login isn't the username.
  const user = field({ autocomplete: 'username' });
  const pass = field({ type: 'password' });
  const code = field({ name: 'mfa_code' });
  form = D.classifyForm([user, pass, code]);
  assert.equal(form.kind, 'login');
  assert.equal(form.otp, code);
  assert.equal(form.username, user);
  assert.equal(D.usernameScore(code), 0);
});

test('disabled and invisible fields are ignored', () => {
  const pass = field({ type: 'password', visible: false });
  assert.equal(D.classifyForm([field({ autocomplete: 'username', disabled: true }), pass]).kind, null);
});

test('password to save', () => {
  const login = D.classifyForm([field({ name: 'user', value: 'vu' }), field({ type: 'password', value: 'hunter2' })]);
  assert.equal(D.passwordForSave(login), 'hunter2');
  const empty = D.classifyForm([field({ type: 'password', value: '' })]);
  assert.equal(D.passwordForSave(empty), null);
  const signup = D.classifyForm([field({ type: 'password', value: 'a1' }), field({ type: 'password', name: 'confirm', value: 'a1' })]);
  assert.equal(D.passwordForSave(signup), 'a1');
  const mismatch = D.classifyForm([field({ type: 'password', value: 'a1' }), field({ type: 'password', name: 'confirm', value: 'a2' })]);
  assert.equal(D.passwordForSave(mismatch), null);
  const change = D.classifyForm([
    field({ type: 'password', autocomplete: 'current-password', value: 'old' }),
    field({ type: 'password', autocomplete: 'new-password', value: 'new' }),
    field({ type: 'password', name: 'repeat', value: 'new' }),
  ]);
  assert.equal(D.passwordForSave(change), 'new');
  assert.equal(D.passwordForSave(D.classifyForm([field({ autocomplete: 'one-time-code', value: '123456' })])), null);
});

test('submit-like buttons', () => {
  assert.ok(D.isSubmitLike({ tagName: 'BUTTON', type: 'submit', text: 'Whatever' }));
  assert.ok(D.isSubmitLike({ tagName: 'INPUT', type: 'submit', value: 'Go' }));
  assert.ok(D.isSubmitLike({ tagName: 'DIV', type: '', text: 'Sign in' }));
  assert.ok(D.isSubmitLike({ tagName: 'A', type: 'button', text: 'Log In' }));
  assert.ok(D.isSubmitLike({ tagName: 'BUTTON', type: 'button', text: 'Continue' }));
  assert.equal(D.isSubmitLike({ tagName: 'BUTTON', type: 'button', text: 'Show password' }), false);
  assert.equal(D.isSubmitLike({ tagName: 'INPUT', type: 'text', value: 'Sign in' }), false);
  assert.equal(D.isSubmitLike({ tagName: 'A', type: 'button', text: 'Forgot password?' }), false);
  assert.equal(D.isSubmitLike(null), false);
});
