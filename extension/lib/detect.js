// Login form detection on plain field descriptions, so it can be tested in Node.
// A field is {tagName, type, name, id, autocomplete, placeholder, ariaLabel, label,
// inputMode, maxLength, visible, disabled, value}; the content script builds these
// from real <input> elements (and keeps the element alongside). Fields are passed in
// document order. Works as a classic content script (globalThis.aikotobaDetect) and as
// a CommonJS module for the tests.
(function (root) {
  'use strict';

  const USER_HINT = /user|login|logon|e-?mail|account|identifier|signin|sign-in|member|nick/;
  const USER_EXCLUDE = /search|query|captcha|coupon|promo|first|last|full.?name|company|city|street|zip|postal/;
  const OTP_STRONG = /otp|totp|2fa|mfa|one-?time|onetime|two-?factor|second-?factor|verification|passcode|authenticator/;
  const OTP_WEAK = /code|pin|token/;
  const OTP_EXCLUDE = /promo|coupon|zip|postal|post-?code|gift|voucher|discount|country|area|referral|invite|captcha|phone/;
  const NEW_HINT = /new|confirm|repeat|retype|re-type|again|verify|password2|passwd2|pass2|pwd2/;
  const CURRENT_HINT = /current|old|existing/;
  const SIGNUP_HINT = /register|registration|signup|sign-up|sign_up|create|join|enrol/;
  const SUBMIT_TEXT =
    /log ?in|log ?on|sign ?in|sign ?on|sign ?up|continue|next|submit|register|create|save|update|change|join|enter|^go$|^ok$|anmelden|weiter|connexion|ログイン|サインイン|登録|次へ|続行/;
  const TEXTLIKE = new Set(['', 'text', 'email', 'tel', 'number']);
  const NEUTRAL_AC = new Set(['on', 'off', 'webauthn', 'section-login', 'shipping', 'billing']);

  const lower = (v) => String(v == null ? '' : v).toLowerCase();
  const typeOf = (f) => lower(f.type || 'text');
  const acTokens = (f) => lower(f.autocomplete).split(/\s+/).filter(Boolean);

  /** Lower-cased name, id, autocomplete, placeholder, aria-label and label text. */
  function hints(f) {
    return [f.name, f.id, f.autocomplete, f.placeholder, f.ariaLabel, f.label]
      .filter((v) => v != null && v !== '')
      .map(lower)
      .join(' ');
  }

  function usable(f) {
    return f && f.visible !== false && !f.disabled;
  }

  function isPasswordField(f) {
    return typeOf(f) === 'password' && !acTokens(f).includes('one-time-code');
  }

  function isOtpField(f) {
    const type = typeOf(f);
    const ac = acTokens(f);
    if (ac.includes('one-time-code')) return type === 'password' || TEXTLIKE.has(type);
    if (!TEXTLIKE.has(type) || type === 'email') return false;
    const h = hints(f);
    if (OTP_EXCLUDE.test(h)) return false;
    if (OTP_STRONG.test(h)) return true;
    if (!OTP_WEAK.test(h)) return false;
    const numeric = lower(f.inputMode) === 'numeric' || type === 'tel' || type === 'number';
    const max = Number(f.maxLength);
    return numeric && max >= 6 && max <= 8;
  }

  /** 2 = surely a username field, 1 = probably, 0 = no. */
  function usernameScore(f) {
    const type = typeOf(f);
    if (!(type === '' || type === 'text' || type === 'email' || type === 'tel')) return 0;
    if (isOtpField(f)) return 0;
    const ac = acTokens(f);
    if (ac.includes('username') || ac.includes('email')) return 2;
    // Other autofill tokens (cc-number, given-name, street-address...) rule it out;
    // "on"/"off" say nothing.
    if (ac.some((t) => !NEUTRAL_AC.has(t))) return 0;
    if (type === 'email') return 2;
    const h = hints(f);
    if (USER_EXCLUDE.test(h)) return 0;
    return USER_HINT.test(h) ? 1 : 0;
  }

  function isNewPassword(f) {
    return acTokens(f).includes('new-password') || (!acTokens(f).includes('current-password') && NEW_HINT.test(hints(f)));
  }

  function isCurrentPassword(f) {
    const ac = acTokens(f);
    if (ac.includes('current-password')) return true;
    return !ac.includes('new-password') && CURRENT_HINT.test(hints(f));
  }

  /**
   * The username field that belongs to a password field: the best candidate before it
   * (closest wins on a tie), else a sure one after it. With no password field, the
   * best sure candidate (a username-first login step).
   */
  function pickUsernameField(fields, anchor) {
    const list = fields.filter(usable);
    let best = null;
    let bestScore = 0;
    const end = anchor ? list.indexOf(anchor) : -1;
    if (anchor && end >= 0) {
      for (let i = 0; i < end; i++) {
        const s = usernameScore(list[i]);
        if (s > 0 && s >= bestScore) {
          best = list[i];
          bestScore = s;
        }
      }
      if (best) return best;
      for (let i = end + 1; i < list.length; i++) if (usernameScore(list[i]) === 2) return list[i];
      return null;
    }
    for (const f of list) {
      const s = usernameScore(f);
      if (s > bestScore) {
        best = f;
        bestScore = s;
      }
    }
    return bestScore === 2 ? best : null;
  }

  /**
   * Classify the fields of one form (or of a page's formless inputs).
   * kind: 'login' | 'signup' | 'change' | 'otp' | 'username' | null
   */
  function classifyForm(fields, formHints) {
    const list = (fields || []).filter(usable);
    const passwords = list.filter(isPasswordField);
    const otp = list.find(isOtpField) || null;
    const result = {
      kind: null,
      username: null,
      passwords,
      currentPassword: null,
      newPasswords: [],
      otp,
    };
    if (passwords.length === 0) {
      if (otp) {
        result.kind = 'otp';
        return result;
      }
      const u = pickUsernameField(list, null);
      if (u) {
        result.kind = 'username';
        result.username = u;
      }
      return result;
    }

    const explicitNew = passwords.filter(isNewPassword);
    const explicitCurrent = passwords.filter((f) => isCurrentPassword(f) && !explicitNew.includes(f));
    const formSaysSignup = SIGNUP_HINT.test(lower(formHints)) || passwords.some((f) => SIGNUP_HINT.test(hints(f)));

    if ((explicitCurrent.length && (explicitNew.length || passwords.length >= 2)) || passwords.length >= 3) {
      result.kind = 'change';
      result.currentPassword = explicitCurrent[0] || passwords[0];
      result.newPasswords = explicitNew.length
        ? explicitNew
        : passwords.filter((f) => f !== result.currentPassword);
    } else if (explicitNew.length || passwords.length === 2 || formSaysSignup) {
      result.kind = 'signup';
      result.newPasswords = passwords.filter((f) => !explicitCurrent.includes(f));
    } else {
      result.kind = 'login';
      result.currentPassword = passwords[0];
    }
    result.username = pickUsernameField(list, passwords[0]);
    return result;
  }

  /** What an icon on this field is for: 'username' | 'password' | 'otp' | null. */
  function fieldRole(field, form) {
    if (!form || !field) return null;
    if (form.otp === field) return 'otp';
    if (form.passwords.includes(field)) return 'password';
    if (form.username === field) return 'username';
    return null;
  }

  /** Is this field one we should offer a generated password in? */
  function wantsNewPassword(field, form) {
    return !!form && (form.kind === 'signup' || form.kind === 'change') && form.newPasswords.includes(field);
  }

  /**
   * The password to offer saving when this form is submitted, or null: the new password
   * for signup/change forms (all new fields must agree), else the password typed.
   */
  function passwordForSave(form) {
    if (!form) return null;
    if (form.kind === 'signup' || form.kind === 'change') {
      const values = form.newPasswords.map((f) => String(f.value || '')).filter(Boolean);
      if (!values.length || values.some((v) => v !== values[0])) return null;
      return values[0];
    }
    if (form.kind === 'login' && form.currentPassword) return String(form.currentPassword.value || '') || null;
    return null;
  }

  /** button: {tagName, type, text, name, id, ariaLabel}. */
  function isSubmitLike(button) {
    if (!button) return false;
    const tag = lower(button.tagName);
    const type = lower(button.type);
    // A <button> with no type attribute is a submit button (el.type reports "submit").
    if ((tag === 'button' || tag === 'input') && type === 'submit') return true;
    if (tag === 'input' && !(type === 'button' || type === 'image')) return false;
    const text = [button.text, button.value, button.ariaLabel, button.name, button.id]
      .filter((v) => v != null && v !== '')
      .map((v) => lower(v).trim())
      .join(' ');
    return SUBMIT_TEXT.test(text);
  }

  const api = {
    hints,
    isPasswordField,
    isOtpField,
    usernameScore,
    isNewPassword,
    isCurrentPassword,
    pickUsernameField,
    classifyForm,
    fieldRole,
    wantsNewPassword,
    passwordForSave,
    isSubmitLike,
  };
  root.aikotobaDetect = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
