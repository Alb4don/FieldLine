export const SAMPLE = [
  'HTTP/1.1 200 OK',
  'Date: Tue, 01 Dec 2026 10:00:00 GMT',
  'Server: Apache/2.4.29 (Ubuntu)',
  'X-Powered-By: PHP/7.2.24',
  'Content-Type: text/html',
  'Strict-Transport-Security: max-age=86400',
  "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://*.cdn.example",
  'X-Frame-Options: ALLOW-FROM https://partner.example',
  'X-XSS-Protection: 1; mode=block',
  'Referrer-Policy: strict-origin-when-cross-origin',
  'Access-Control-Allow-Origin: null',
  'Access-Control-Allow-Credentials: true',
  'Cache-Control: public, max-age=3600',
  'Set-Cookie: SESSIONID=9f2c4b7e1a; Path=/; HttpOnly',
  'Set-Cookie: __Host-csrf=77ab01; Path=/; Secure; SameSite=Strict',
  ''
].join('\n');
