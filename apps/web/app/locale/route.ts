import { NextResponse } from 'next/server';

function safeNext(value: string | null): string {
  if (!value || !value.startsWith('/') || value.startsWith('//') || value.includes('\\')) return '/';
  return value;
}

export async function GET(request: Request) {
  const url = new URL(request.url);
  const lang = url.searchParams.get('lang') === 'tr' ? 'tr' : 'en';
  const next = safeNext(url.searchParams.get('next'));
  const forwardedProto = request.headers.get('x-forwarded-proto')?.split(',')[0]?.trim();
  const proto = forwardedProto || url.protocol.replace(/:$/, '');
  const host = request.headers.get('host') || url.host;
  const response = NextResponse.redirect(new URL(next, `${proto}://${host}`));
  response.cookies.set('vfw_lang', lang, {
    path: '/',
    maxAge: 60 * 60 * 24 * 365,
    sameSite: 'lax',
    httpOnly: false,
    secure: proto === 'https',
  });
  return response;
}
