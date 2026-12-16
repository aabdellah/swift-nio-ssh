#!/bin/bash
# rsa-security-framework-lint-test.sh - RSA runs on the Security framework only, and never over SHA-1.
#
# Every RSA key, signature and verification in Sources/ goes through NIOSSHRSAPublicKey and
# NIOSSHRSAPrivateKey (Security framework). The _CryptoExtras RSA API (_RSA) is gone from Sources/, and
# so is every road to the ssh-rsa signature algorithm (RSA over SHA-1): the Security SHA-1 RSA algorithms
# in either spelling (.rsaSignatureMessagePKCS1v15SHA1, kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA1),
# the raw RSA algorithms that let a caller hash with SHA-1 by hand, CC_SHA1, Insecure.SHA1, and every
# "ssh-rsa" literal except the exact key-type lines listed in ALLOWED below.
# _RSA is matched as a name of its own, so an identifier that ends in it (OpenSSH's KEY_RSA, named in a
# comment) is not a finding, while _RSA after any other character or at the start of a line still is.
# _CryptoExtras itself still links for the AES-CTR and ChaCha20 transport ciphers only.
#
# Usage: Scripts/tests/rsa-security-framework-lint-test.sh
#   Scans Sources/ (must be clean), then runs itself on planted trees: each banned shape must fail it.
#   RSA_LINT_SOURCES=<dir> scans <dir> alone: prints each finding, exits 1 when there is one, else 0.
set -uo pipefail

BANNED_CASE='(^|[^A-Za-z0-9])_RSA([^A-Za-z0-9_]|$)|Insecure\.SHA1'
BANNED_ANY_CASE='RSASignature(Message|Digest)PKCS1v15SHA1|RSASignatureRaw|PKCS1v15Raw|CC_SHA1|insecurePKCS1v1_5'
# "ssh-rsa" is the RFC 8332 key-type name: allowed only on these exact <path>:<line> entries.
# The three keyTypeFamily(ofAlgorithmName:) lines in NIOSSHPublicKey.swift name the key TYPE only: its one
# caller (readUserAuthPKOKMessage) checks that a PK_OK's algorithm name and key blob are the same key
# type. The signature that follows uses the client's own key.signatureAlgorithm (rsa-sha2-256/512), and
# readSSHSignature accepts no "ssh-rsa" signature, so SHA-1 is never offered or accepted there.
ALLOWED='NIOSSH/Key Exchange/SSHKeyExchangeStateMachine.swift:                let keyIsRSA = message.hostKey.keyPrefix.elementsEqual("ssh-rsa".utf8)
NIOSSH/Keys And Signatures/NIOSSHPublicKey.swift:    internal static let rsaPublicKeyPrefix = "ssh-rsa".utf8
NIOSSH/Keys And Signatures/NIOSSHPublicKey.swift:    /// "ssh-rsa", "rsa-sha2-256" and "rsa-sha2-512" are all "ssh-rsa", and each certificate name maps
NIOSSH/Keys And Signatures/NIOSSHPublicKey.swift:        case "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512":
NIOSSH/Keys And Signatures/NIOSSHPublicKey.swift:            family = "ssh-rsa"'

if [ -n "${RSA_LINT_SOURCES:-}" ]; then
    cd "$RSA_LINT_SOURCES" || { echo "scan error: cannot enter $RSA_LINT_SOURCES"; exit 1; }
    # A grep error (exit above 1, or an unreadable file it reports and skips) is a finding, so a broken
    # scan never reads as clean.
    scan() {
        local out rc
        out="$(/usr/bin/git -c core.fsmonitor=false grep --no-index "$@" -- . 2>&1)"
        rc=$?
        [ "$rc" -le 1 ] || out="${out:+$out
}scan error: git grep exited $rc"
        printf '%s' "$out"
    }
    findings="$(scan -n -E "$BANNED_CASE")
$(scan -n -i -E "$BANNED_ANY_CASE")
$(scan -F '"ssh-rsa"' | /usr/bin/grep -v -x -F -f <(printf '%s\n' "$ALLOWED"))"
    findings="$(printf '%s\n' "$findings" | /usr/bin/grep -v '^$')"
    [ -z "$findings" ] && exit 0
    printf '%s\n' "$findings" | /usr/bin/cut -c1-200
    exit 1
fi

ROOT="$(cd "$(/usr/bin/dirname "$0")/../.." && pwd)"
SELF="$ROOT/Scripts/tests/rsa-security-framework-lint-test.sh"
PASS=0; FAIL=0
ok() { PASS=$((PASS + 1)); echo "  ok   $1"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL $1"; }

if found="$(RSA_LINT_SOURCES="$ROOT/Sources" /bin/bash "$SELF")"; then
    ok "Sources/ names no _RSA API and no ssh-rsa (SHA-1) signature road"
else
    bad "Sources/ still holds a removed RSA name:"
    printf '%s\n' "$found"
fi

TMP="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/rsa-lint.XXXXXX")" || exit 2
trap '/bin/chmod -R u+rw "$TMP" 2>/dev/null; /bin/rm -rf "$TMP"' EXIT
# Runs the lint on a tree holding one planted line at <path>; prints the lint's exit code.
lint_planted() {
    /bin/rm -rf "$TMP/tree"; /bin/mkdir -p "$TMP/tree/$(/usr/bin/dirname "$1")"
    printf '%s\n' "$2" >"$TMP/tree/$1"
    RSA_LINT_SOURCES="$TMP/tree" /bin/bash "$SELF" >/dev/null 2>&1
    echo $?
}
while IFS= read -r entry; do
    [ "$(lint_planted "${entry%%:*}" "${entry#*:}")" = 0 ] && ok "allowed: ${entry%%:*}" || bad "flagged an allowed line: ${entry%%:*}"
done <<<"$ALLOWED"
[ "$(lint_planted Other.swift 'let hash = NIOSSHRSASignatureHash.sha512; let a: SecKeyAlgorithm = .rsaSignatureMessagePKCS1v15SHA256')" = 0 ] \
    && ok "allowed: the RFC 8332 hashes" || bad "flagged an RFC 8332 hash"
[ "$(lint_planted Other.swift "            // One RSA key, as OpenSSH's single KEY_RSA compares (sshkey_equal).")" = 0 ] \
    && ok "allowed: KEY_RSA named in a comment" || bad "flagged KEY_RSA in a comment"
for shape in \
    'let key = try _RSA.Signing.PrivateKey(keySize: .bits2048)' \
    'let k = (_RSA.Signing.PublicKey(derRepresentation: d))' \
    '_RSA.Signing.PublicKey.self' \
    'let a: SecKeyAlgorithm = .rsaSignatureMessagePKCS1v15SHA1' \
    'let a: SecKeyAlgorithm = .rsaSignatureDigestPKCS1v15SHA1' \
    'let a = kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA1' \
    'let a = kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA1' \
    'let a: SecKeyAlgorithm = .rsaSignatureRaw' \
    'let a = kSecKeyAlgorithmRSASignatureRaw' \
    'let a: SecKeyAlgorithm = .rsaSignatureDigestPKCS1v15Raw' \
    'CC_SHA1(bytes, length, &digest)' \
    'let p = _RSA.Signing.Padding.insecurePKCS1v1_5' \
    'let d = Insecure.SHA1.hash(data: data)' \
    'static let legacy = "ssh-rsa".utf8' \
    'let keyIsRSA = other.keyPrefix.elementsEqual("ssh-rsa".utf8)'; do
    [ "$(lint_planted Planted.swift "$shape")" = 1 ] && ok "fails on: $shape" || bad "passed: $shape"
done
# An allowed line in another file is a finding: the allowance is per file and line, not per keyword.
[ "$(lint_planted Planted.swift '    internal static let rsaPublicKeyPrefix = "ssh-rsa".utf8')" = 1 ] \
    && ok "fails on an allowed line moved to another file" || bad "passed an allowed line in another file"
/bin/rm -rf "$TMP/tree"; /bin/mkdir -p "$TMP/tree"; printf 'let x = 1\n' >"$TMP/tree/Broken.swift"
/bin/chmod 000 "$TMP/tree/Broken.swift"
RSA_LINT_SOURCES="$TMP/tree" /bin/bash "$SELF" >/dev/null 2>&1
[ $? = 1 ] && ok "fails on an unreadable file" || bad "an unreadable file read as clean"

echo "rsa-security-framework-lint: $PASS passed, $FAIL failed"
if [ "$FAIL" -eq 0 ]; then echo "PASS rsa-security-framework-lint"; exit 0; fi
echo "FAIL rsa-security-framework-lint"; exit 1
