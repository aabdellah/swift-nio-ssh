#!/bin/bash
# rsa-security-framework-lint-test.sh - RSA runs on the Security framework only, and never over SHA-1.
#
# Every RSA key, signature and verification in Sources/ goes through NIOSSHRSAPublicKey and
# NIOSSHRSAPrivateKey (Security framework). The _CryptoExtras RSA API (_RSA) is gone from Sources/, and
# so is every road to the ssh-rsa signature algorithm (RSA over SHA-1): the Security SHA-1 RSA
# algorithms, Insecure.SHA1, and any "ssh-rsa" literal other than the RFC 8332 key-blob prefix.
# _CryptoExtras itself still links for the AES-CTR and ChaCha20 transport ciphers only.
#
# The scan runs on this tree (must be clean) and on a planted tree (each banned shape must be found).
#
# Usage: Scripts/tests/rsa-security-framework-lint-test.sh
set -uo pipefail
ROOT="$(cd "$(/usr/bin/dirname "$0")/../.." && pwd)"
PASS=0; FAIL=0
ok() { PASS=$((PASS + 1)); echo "  ok   $1"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL $1"; }

BANNED='_RSA([^A-Za-z0-9_]|$)|rsaSignature(Message|Digest)PKCS1v15SHA1|insecurePKCS1v1_5|Insecure\.SHA1'

# Prints every offending line under <dir>; prints nothing when the tree is clean.
# A grep that errors (exit above 1) prints a scan error, so a broken scan never reads as clean.
scan() {
    local dir="$1" rc literal
    (cd "$dir" && /usr/bin/git -c core.fsmonitor=false grep --no-index -n -E "$BANNED" -- .)
    rc=$?; [ "$rc" -le 1 ] || echo "scan error: git grep exited $rc"
    literal="$(cd "$dir" && /usr/bin/git -c core.fsmonitor=false grep --no-index -n -F '"ssh-rsa"' -- .)"
    rc=$?; [ "$rc" -le 1 ] || echo "scan error: git grep exited $rc"
    [ -z "$literal" ] || printf '%s\n' "$literal" | /usr/bin/grep -v -E 'KeyPrefix|keyPrefix'
    return 0
}

found="$(scan "$ROOT/Sources")"
if [ -z "$found" ]; then
    ok "Sources/ names no _RSA API and no ssh-rsa (SHA-1) signature road"
else
    bad "Sources/ still holds a removed RSA name:"
    printf '%s\n' "$found" | /usr/bin/cut -c1-200
fi

TMP="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/rsa-lint.XXXXXX")" || exit 2
trap '/bin/rm -rf "$TMP"' EXIT
plant() { printf '%s\n' "$2" >"$TMP/$1.swift"; }
plant clean 'let prefix = "ssh-rsa".utf8 // rsaPublicKeyPrefix'
[ -z "$(scan "$TMP")" ] && ok "the key-blob prefix is allowed" || bad "the key-blob prefix was flagged"
/bin/rm -f "$TMP/clean.swift"
for shape in \
    'let key = try _RSA.Signing.PrivateKey(keySize: .bits2048)' \
    'let a: SecKeyAlgorithm = .rsaSignatureMessagePKCS1v15SHA1' \
    'let a: SecKeyAlgorithm = .rsaSignatureDigestPKCS1v15SHA1' \
    'let p = _RSA.Signing.Padding.insecurePKCS1v1_5' \
    'let d = Insecure.SHA1.hash(data: data)' \
    'static let legacy = "ssh-rsa".utf8'; do
    plant shape "$shape"
    [ -n "$(scan "$TMP")" ] && ok "found: $shape" || bad "missed: $shape"
    /bin/rm -f "$TMP/shape.swift"
done

echo "rsa-security-framework-lint: $PASS passed, $FAIL failed"
if [ "$FAIL" -eq 0 ]; then echo "PASS rsa-security-framework-lint"; exit 0; fi
echo "FAIL rsa-security-framework-lint"; exit 1
