import { describe, expect, it } from 'vitest';
import { parseSmtpReplyBuffer } from '../src/providers/smtp-parse';
import { probeSmtpStartTls } from '../src/providers/smtp';

describe('parseSmtpReplyBuffer', () => {
  it('parses multiline and single-line replies and leaves later bytes in rest', () => {
    const multiline = parseSmtpReplyBuffer(Buffer.from('250-mail.example.com\r\n250-STARTTLS\r\n250 SIZE 1000\r\n'));
    expect(multiline.error).toBeUndefined();
    expect(multiline.reply).toEqual({
      code: 250,
      lines: ['250-mail.example.com', '250-STARTTLS', '250 SIZE 1000'],
    });
    expect(multiline.rest.length).toBe(0);

    const combined = Buffer.from('220 hello\r\n250 second\r\n');
    const first = parseSmtpReplyBuffer(combined);
    expect(first.reply).toEqual({ code: 220, lines: ['220 hello'] });
    expect(first.rest.toString('utf8')).toBe('250 second\r\n');
  });

  it('waits for a complete reply', () => {
    const partial = Buffer.from('250-mail.example.com\r\n250 START');
    const waiting = parseSmtpReplyBuffer(partial);
    expect(waiting.reply).toBeNull();
    expect(waiting.error).toBeUndefined();
    const complete = parseSmtpReplyBuffer(Buffer.concat([waiting.rest, Buffer.from('TLS\r\n')]));
    expect(complete.reply?.code).toBe(250);
    expect(complete.reply?.lines).toHaveLength(2);
  });

  it('rejects malformed and inconsistent replies', () => {
    expect(parseSmtpReplyBuffer(Buffer.from('hello there\r\n')).error).toBeTruthy();
    expect(parseSmtpReplyBuffer(Buffer.from('250-one\r\n251 two\r\n')).error).toBeTruthy();
  });
});

describe('SMTP probe safety', () => {
  it('refuses loopback and metadata addresses before any connection', async () => {
    const loopback = await probeSmtpStartTls('127.0.0.1', { timeoutMs: 300, ehloName: 'audit.test' });
    expect(loopback.reachable).toBe(false);
    expect(loopback.reachable === false && loopback.reason).toMatch(/SSRF/);

    const metadata = await probeSmtpStartTls('169.254.169.254', { timeoutMs: 300, ehloName: 'audit.test' });
    expect(metadata.reachable).toBe(false);
    expect(metadata.reachable === false && metadata.reason).toMatch(/SSRF/);
  });
});
