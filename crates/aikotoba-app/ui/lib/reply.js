// Helpers for agent replies ({type: ...}) and errors.

export class ReplyError extends Error {
  constructor(reply) {
    super(reply && reply.message ? reply.message : 'Unexpected reply');
    this.name = 'ReplyError';
    this.code = reply && reply.code ? reply.code : 'internal';
    this.reply = reply;
  }
}

export function isError(reply) {
  return !reply || typeof reply !== 'object' || reply.type === 'error';
}

/** Return the reply if its type is one of `types`, else throw a ReplyError. */
export function ensure(reply, ...types) {
  if (reply && typeof reply === 'object' && types.includes(reply.type)) return reply;
  if (reply && reply.type === 'error') throw new ReplyError(reply);
  throw new ReplyError({ code: 'internal', message: `Unexpected reply${reply && reply.type ? ` "${reply.type}"` : ''}` });
}

const FRIENDLY = {
  locked: 'The vault is locked.',
  wrong_password: 'Wrong password.',
  not_found: 'Not found.',
  ambiguous: 'More than one item matches.',
  not_paired: 'That browser is not paired.',
  forbidden: 'Not allowed.',
};

function capitalize(s) {
  return s ? s[0].toUpperCase() + s.slice(1) : s;
}

/** A sentence for the user from an error reply, a ReplyError, an Error or a string. */
export function errorText(err) {
  if (err == null) return 'Something went wrong.';
  if (typeof err === 'string') return capitalize(err);
  const code = err.code || (err.reply && err.reply.code);
  const message = err.message || (err.reply && err.reply.message) || '';
  if (code && FRIENDLY[code]) return FRIENDLY[code];
  if (message) {
    const m = capitalize(String(message));
    return /[.!?]$/.test(m) ? m : `${m}.`;
  }
  return 'Something went wrong.';
}
