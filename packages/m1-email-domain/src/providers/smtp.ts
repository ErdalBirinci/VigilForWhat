import { X509Certificate } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { connect as netConnect, type Socket } from 'node:net';
import { connect as tlsConnect, checkServerIdentity, type TLSSocket } from 'node:tls';
import { classifyAddress } from '@vigil/net-guard';
import type { SmtpProbeResult } from '../types';
import { parseSmtpReplyBuffer, type SmtpReply } from './smtp-parse';

const SMTP_PORT = 25;

/**
 * Opens a normal SMTP session to an MX host on port 25, sends EHLO and STARTTLS only, and reads the
 * certificate. It never authenticates, sends mail or tries any other command.
 * The MX host must resolve only to public addresses; the validated IP is pinned for the connection.
 */
export async function probeSmtpStartTls(
  mxHost: string,
  options: { timeoutMs: number; ehloName: string },
): Promise<SmtpProbeResult> {
  const normalizedHost = mxHost.trim().toLowerCase().replace(/\.$/, '');
  if (!normalizedHost) return { reachable: false, reason: 'MX host name is empty' };

  let resolved: Array<{ address: string; family: number }>;
  try {
    resolved = await lookup(normalizedHost, { all: true, verbatim: true });
  } catch {
    return { reachable: false, reason: 'MX host name did not resolve' };
  }
  if (resolved.length === 0) return { reachable: false, reason: 'MX host name did not resolve' };
  for (const entry of resolved) {
    const classification = classifyAddress(entry.address);
    if (classification.blocked) {
      return { reachable: false, reason: 'MX host resolves to a non-public address; connection refused by the SSRF guard' };
    }
  }
  const target = resolved[0]!;

  return new Promise<SmtpProbeResult>((resolve) => {
    let settled = false;
    let socket: Socket | undefined;
    let buffer = Buffer.alloc(0);
    let phase: 'greeting' | 'ehlo' | 'starttls' = 'greeting';

    const finish = (result: SmtpProbeResult): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket?.removeAllListeners();
      socket?.on('error', () => undefined);
      socket?.destroy();
      resolve(result);
    };

    const timer = setTimeout(() => finish({ reachable: false, reason: 'SMTP probe timed out' }), options.timeoutMs);

    const send = (line: string): void => {
      if (!socket || socket.destroyed) {
        finish({ reachable: false, reason: 'SMTP connection closed before the command could be sent' });
        return;
      }
      socket.write(`${line}\r\n`);
    };

    const upgradeToTls = (rawSocket: Socket): void => {
      rawSocket.removeListener('data', onData);
      let tlsSocket: TLSSocket;
      try {
        tlsSocket = tlsConnect({
          socket: rawSocket,
          servername: normalizedHost,
          rejectUnauthorized: false,
          // Host name verification is computed separately so the report can separate chain and name problems.
          checkServerIdentity: () => undefined,
        });
      } catch {
        finish({ reachable: false, reason: 'TLS handshake could not start' });
        return;
      }
      socket = tlsSocket;
      tlsSocket.setTimeout(options.timeoutMs, () => finish({ reachable: false, reason: 'TLS handshake timed out' }));
      tlsSocket.once('error', () => finish({ reachable: false, reason: 'TLS handshake failed' }));
      tlsSocket.once('close', () => {
        if (!settled) finish({ reachable: false, reason: 'TLS connection closed before the handshake completed' });
      });
      tlsSocket.once('secureConnect', () => {
        if (settled) return;
        const peer = tlsSocket.getPeerCertificate();
        if (!peer || !peer.raw) {
          finish({ reachable: true, starttlsSupported: true });
          return;
        }
        try {
          const certificate = new X509Certificate(peer.raw);
          const validFromMs = Date.parse(certificate.validFrom);
          const validToMs = Date.parse(certificate.validTo);
          const daysRemaining = Number.isFinite(validToMs) ? Math.floor((validToMs - Date.now()) / 86_400_000) : -1;
          const hostnameError = checkServerIdentity(normalizedHost, peer);
          finish({
            reachable: true,
            starttlsSupported: true,
            certificate: {
              validFrom: Number.isFinite(validFromMs) ? new Date(validFromMs).toISOString() : certificate.validFrom,
              validTo: Number.isFinite(validToMs) ? new Date(validToMs).toISOString() : certificate.validTo,
              daysRemaining,
              hostnameValid: !hostnameError,
              trusted: tlsSocket.authorized === true,
              pem: certificate.toString(),
              subject: certificate.subject,
              issuer: certificate.issuer,
            },
          });
        } catch {
          finish({ reachable: true, starttlsSupported: true });
        }
      });
    };

    const handleReply = (reply: SmtpReply): void => {
      if (phase === 'greeting') {
        if (reply.code !== 220) {
          finish({ reachable: false, reason: `SMTP greeting returned code ${reply.code}` });
          return;
        }
        phase = 'ehlo';
        send(`EHLO ${options.ehloName}`);
        return;
      }
      if (phase === 'ehlo') {
        if (reply.code !== 250) {
          finish({ reachable: false, reason: `SMTP EHLO returned code ${reply.code}` });
          return;
        }
        const capabilities = reply.lines.map((line) => line.slice(4).trim().toUpperCase());
        const offersStartTls = capabilities.some((capability) => capability === 'STARTTLS' || capability.startsWith('STARTTLS '));
        if (!offersStartTls) {
          finish({ reachable: true, starttlsSupported: false });
          return;
        }
        phase = 'starttls';
        send('STARTTLS');
        return;
      }
      // phase === 'starttls'
      if (reply.code !== 220) {
        finish({ reachable: true, starttlsSupported: false });
        return;
      }
      upgradeToTls(socket!);
    };

    const onData = (chunk: Buffer): void => {
      if (settled) return;
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > 65_536) {
        finish({ reachable: false, reason: 'SMTP response was too large' });
        return;
      }
      const parsed = parseSmtpReplyBuffer(buffer);
      if (parsed.error) {
        finish({ reachable: false, reason: 'SMTP server sent an invalid response' });
        return;
      }
      buffer = Buffer.from(parsed.rest);
      if (parsed.reply) handleReply(parsed.reply);
    };

    try {
      const rawSocket = netConnect({ host: target.address, port: SMTP_PORT, family: target.family === 6 ? 6 : 4 });
      socket = rawSocket;
      rawSocket.setTimeout(options.timeoutMs, () => finish({ reachable: false, reason: 'SMTP connection timed out' }));
      rawSocket.on('error', () => finish({ reachable: false, reason: 'SMTP connection failed' }));
      rawSocket.on('close', () => {
        if (!settled) finish({ reachable: false, reason: 'SMTP connection closed before the handshake completed' });
      });
      rawSocket.on('data', onData);
    } catch {
      finish({ reachable: false, reason: 'SMTP connection could not start' });
    }
  });
}
