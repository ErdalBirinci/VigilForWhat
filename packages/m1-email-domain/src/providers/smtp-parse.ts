export interface SmtpReply {
  code: number;
  lines: string[];
}

export interface SmtpReplyParseResult {
  reply: SmtpReply | null;
  rest: Buffer;
  error?: string;
}

/**
 * Parses one complete SMTP reply from a buffer. Multiline replies ("250-..." then "250 ...") are
 * combined. If the buffer does not yet contain a complete reply, reply is null and rest is the input.
 */
export function parseSmtpReplyBuffer(buffer: Buffer): SmtpReplyParseResult {
  const lines: string[] = [];
  let code: number | undefined;
  let offset = 0;

  while (offset < buffer.length) {
    const newline = buffer.indexOf(0x0a, offset);
    if (newline === -1) return { reply: null, rest: buffer };
    const line = buffer.subarray(offset, newline).toString('utf8').replace(/\r$/, '');
    const match = /^(\d{3})([ -])(.*)$/.exec(line);
    if (!match) return { reply: null, rest: buffer, error: 'Malformed SMTP reply line' };
    const lineCode = Number(match[1]);
    if (code === undefined) code = lineCode;
    else if (code !== lineCode) return { reply: null, rest: buffer, error: 'Inconsistent SMTP reply codes' };
    lines.push(line);
    offset = newline + 1;
    if (match[2] === ' ') return { reply: { code, lines }, rest: buffer.subarray(offset) };
  }
  return { reply: null, rest: buffer };
}
