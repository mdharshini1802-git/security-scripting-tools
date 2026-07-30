# JWT Decoder & Security Analyzer

A command-line tool that decodes JWTs and flags common security misconfigurations.

## Why I built this
Most modern web applications use token-based authentication via JWTs. JWT itself isn't inherently insecure, but improper implementation — missing server-side validation, weak algorithms, or trusting client-controlled headers — can turn it into a critical authentication vulnerability. I built this tool instead of relying solely on Burp extensions, so I could understand the checks at a code level and incrementally add more detections as I come across new JWT attack patterns during testing.

## What it does
- Decodes JWT header and payload (base64url)
- Flags known JWT vulnerability patterns:
  - `alg: none` bypass
  - HS256 / algorithm confusion risk
  - Missing `exp` / `iat` claims
  - `jku` / `jwk` header injection risk
  - `kid` parameter injection risk
  - Sensitive/privilege claims in payload (role, admin, etc.)

## Usage
```bash
python jwt_analyzer.py <your_jwt_here>
```

## Example output
```
=== HEADER ===
{
  "alg": "HS256",
  "typ": "JWT"
}

=== PAYLOAD ===
{
  "sub": "1234567890",
  "name": "John Doe",
  "iat": 1516239022
}

=== SIGNATURE (raw) ===
SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c

=== SECURITY FINDINGS ===
[INFO] HS256 in use — check for weak shared secret, or algorithm confusion if server also supports RS256
[MEDIUM] No 'exp' claim — token may never expire
```

## What I'd add next
Brute-forcing weak/common secrets when alg: HS256 is used, Signature verification against a known or provided secret, Algorithm confusion testing (using a known RSA public key as an HMAC secret) 