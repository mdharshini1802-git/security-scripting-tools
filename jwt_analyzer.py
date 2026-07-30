import base64
import json
import argparse

def base64url_decode(data):
    padding = '=' * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def decode_jwt(token):
    parts = token.split('.')
    if len(parts) != 3:
        raise ValueError("Not a valid JWT — expected header.payload.signature")

    header = json.loads(base64url_decode(parts[0]))
    payload = json.loads(base64url_decode(parts[1]))
    signature = parts[2]

    return header, payload, signature

def analyze_jwt(header, payload):
    findings = []

    alg = header.get('alg', '').lower()

    # Check 1: alg none vulnerability
    if alg == 'none':
        findings.append("[CRITICAL] alg=none detected — server may skip signature verification entirely")

    # Check 2: weak/symmetric algorithm awareness
    elif alg == 'hs256':
        findings.append(
            "[INFO] HS256 in use — check for weak shared secret, or algorithm confusion if server also supports RS256")

    # Check 3: missing expiry
    if 'exp' not in payload:
        findings.append("[MEDIUM] No 'exp' claim — token may never expire")

    # Check 4: missing issued-at
    if 'iat' not in payload:
        findings.append("[LOW] No 'iat' claim — can't verify when token was issued")

    # Check 5: jku header injection risk
    if 'jku' in header:
        findings.append(
            f"[HIGH] 'jku' header present ({header['jku']}) — check if server fetches this URL without validating it's trusted")

    # Check 6: embedded jwk risk
    if 'jwk' in header:
        findings.append(
            "[HIGH] 'jwk' header present — embedded public key, check if server trusts it blindly instead of using its own stored key")

    # Check 7: kid parameter injection
    if 'kid' in header:
        findings.append(
            f"[INFO] 'kid' present ({header['kid']}) — test for path traversal, SQLi, or command injection in key lookup logic")

    # Check 8: sensitive/privilege-related claims in payload
    sensitive_keys = ['password', 'role', 'admin', 'isadmin', 'is_admin']
    for key in payload:
        if key.lower() in sensitive_keys:
            findings.append(
               f"[MEDIUM] Sensitive/privilege claim found: '{key}' = {payload[key]} — check if this is trusted client-side without server-side re-verification")

    # Check 9: alg missing entirely from header
    if 'alg' not in header:
        findings.append("[HIGH] No 'alg' field in header — unusual, check how the server handles this")

    return findings


def main():
    parser = argparse.ArgumentParser(description="JWT structural/security analyzer")
    parser.add_argument("token", help="The JWT to decode and analyze")
    args = parser.parse_args()

    try:
        header, payload, signature = decode_jwt(args.token)
    except ValueError as e:
        print(f"[ERROR] {e}")
        return

    print("=== HEADER ===")
    print(json.dumps(header, indent=2))

    print("\n=== PAYLOAD ===")
    print(json.dumps(payload, indent=2))

    print("\n=== SIGNATURE (raw) ===")
    print(signature)

    print("\n=== SECURITY FINDINGS ===")
    findings = analyze_jwt(header, payload)
    if findings:
        for f in findings:
            print(f)
    else:
        print("No obvious issues detected.")


if __name__ == "__main__":
    main()