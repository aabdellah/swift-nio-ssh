//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Crypto
import Foundation
import NIOCore
import NIOFoundationCompat
import XCTest

@testable import NIOSSH

/// A minimal `Digest`-conforming wrapper over arbitrary bytes, used to exercise the EXACT
/// production KEX verify path (`isValidSignature(_:for: DigestBytes)` Digest overload at
/// `EllipticCurveKeyExchange.swift:161`) with a captured exchange hash. The verify path only
/// touches `withUnsafeBytes` (ContiguousBytes); the other conformances are trivial.
struct RawExchangeHashDigest: Digest {
    static var byteCount: Int { 0 }  // unused by the verify path
    let bytes: [UInt8]

    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try self.bytes.withUnsafeBytes(body)
    }

    func makeIterator() -> Array<UInt8>.Iterator { self.bytes.makeIterator() }
    var description: String { "RawExchangeHashDigest(\(self.bytes.count) bytes)" }
    static func == (lhs: RawExchangeHashDigest, rhs: RawExchangeHashDigest) -> Bool { lhs.bytes == rhs.bytes }
    func hash(into hasher: inout Hasher) { hasher.combine(self.bytes) }
}

/// Golden-vector verification for RSA SHA-2 host-key signatures (C3).
///
/// CRITICAL (C1 lesson): hermetic NIO-to-NIO round-trip tests prove only self-consistency —
/// both ends run the same (possibly wrong) code and agree with each other. These vectors are
/// the NON-CIRCULAR gate: the `(public key, message H, signature)` triple was produced by an
/// independent implementation (OpenSSL `dgst -sha512/-sha256 -sign`) using a fixed RSA host
/// key, and the signature was independently re-verified with `openssl dgst -verify`
/// ("Verified OK") BEFORE being committed here. The public key string is the OpenSSH wire
/// encoding of the SAME fixed key exported by real `ssh-keygen -e -m PKCS8`.
///
/// OpenSSL and OpenSSH produce byte-identical `RSASSA-PKCS1-v1_5(SHA-x, message)` encodings
/// (same DigestInfo OID + PKCS#1 v1.5 padding), so a vector that OpenSSL signs and re-verifies
/// is exactly what a real OpenSSH server emits for an `rsa-sha2-512` / `rsa-sha2-256` host-key
/// signature over the exchange hash.
///
/// Provenance (see docs/superpowers/plans/2026-05-29-c3-rsa-host-key-verification.md Task 6):
///   - Fixed host key: SSHClientKit `test-fixtures/rsa-host/ssh_host_rsa_key` (3072-bit RSA,
///     fingerprint SHA256:FZxPeTbDW84i1FGGBijTaGZqTE1YdVQIusgepKbclQo, comment c3-golden-host).
///   - H: a fixed 64-byte message standing in for the KEX exchange hash (the RSA layer signs
///     SHA-x(H), so H's size is irrelevant to the test's fidelity).
///   - Signatures: `openssl dgst -sha512/-sha256 -sign <key> H` ; re-verified with
///     `openssl dgst -sha512/-sha256 -verify <pub.pem> -signature sig H` → "Verified OK".
final class RSAHostKeyVerificationVectorTests: XCTestCase {
    /// OpenSSH wire encoding of the fixed 3072-bit RSA host key (ssh-keygen output).
    static let hostKeyOpenSSHString =
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDpuuMCAyAKv5nsb0e3tnHe7CGdPhjBEV+BTAdhSC9Vosy0i"
        + "us0SimgqSM+q72puS/jEnH/3uSLArjXyhY4WPvwYWaiDq4MaPfo0fELTlxx9xoNJNm/tnJifg8ZiErvz5AS"
        + "eWG+twtIPpt5gEcyNeMdkPxkH4CI/XqzuKy7jMv1gWk8emJsWOQyk5ApRBP/ETZfcjnzUdx+wIUNZXA7LGC"
        + "qpJUaR+skbf3Tkk/hdYOT9TH+DJAG8Z9ClPxE0ToUEQ885CcIZLVU+/LIQUPkPImIaqoBjQgRJaM3IXdPIX"
        + "Yk+EYi9Q+xZs6lO6MyQ0wrhx6HWGmki2Qk+Fg4sTcnPyNuJqN38zyTnl8hZoWZDrIhZrnlSIb/5j0AgbnHO"
        + "dsS9HQW0yl7KTVp355R5ujCUHP/jjgL7OKmAP1ZH1VrefPh3qZ034uuS5LWo3+Ld7xb2ajxbSj7L2KfmjFX"
        + "u5MXLW3flLPyboap2kvQUUXmyuluUgtuvyNcdDUYTov10wY2HCU= c3-golden-host"

    /// The fixed 64-byte "exchange hash" message that was signed.
    static let exchangeHashB64 =
        "DRQbIikwNz5FTFNaYWhvdn2Ei5KZoKeutbzDytHY3+bt9PsCCRAXHiUsMzpBSE9WXWRrcnmAh46VnKOqsbi/xg=="

    /// Full SSH-wire signature blob `string("rsa-sha2-512") || string(rawSig)` for H.
    static let signatureBlob512B64 =
        "AAAADHJzYS1zaGEyLTUxMgAAAYBte9BJqBkbIG4e95xz+cC89Az/CsAAaHatIpkm1mDuZfpmhAu2tZrz2khF/Ncm"
        + "PuZrkb4UWAr/f9aj3zD9pwcCdabyFxK35IYzmOSNt4cefycODnBRdNwqI+/gfOKp5iCpN3IWS/ePaYsnGwJZzt1"
        + "Uc53i2FpUKAtucFlrd8F5wzg8+c6LyqSyjUec+6xYKRCvNIkwXqES75lrRIJhEFNxjuKLx6qLG2cWvHCsPfNUsv"
        + "RNBa2+tUMIFW+6LTc9L37OFA4YN0vjZrbtV0RzycNgRhRo+j9ujv3hVQnkcN/E98Jbv5PKzM6yFw1tSfI5oYisW"
        + "vX0oKPKjBVW5mg7cG4rWNwVv0iOlSzouZ4nQ4Q4zJtttTN3ti1Z8qEaCwGTVvc7Fn1oINvvH+WX/wDaBwYzpXo3"
        + "lQqvMNz3iLhINp+Z0VSG0kD3ZEHqVxzPkKf5FPMZLhRgtHbA9rU4eDB8S7uPyA/Lqd1Gbh0q2wgSzf6gCoM22e+"
        + "dnwSeyWKah0h2VGM="

    /// Full SSH-wire signature blob `string("rsa-sha2-256") || string(rawSig)` for H.
    static let signatureBlob256B64 =
        "AAAADHJzYS1zaGEyLTI1NgAAAYCfaNfWSkbuE7lBS7MadLoJSVL0SxsA0plX0d57sFcJ5xm7XByRQ+GnNmyMj5DB5"
        + "ZjYgLrSlCSuEMRxRN0sAJ2kVy4i1k+7ZHvXXujSEA+ydm+IpPUJbQElUeeHDGIH2iFWM+NzX/5kVEWnu/ova+Js"
        + "wjVPw5PmlZxdKWM+E8Chd1fgdE5om0WPHlD8pP7ceNF8dBmJYxisIaIfozjwGb+deW3N+O7LyK++5GMjbSnAT2yn"
        + "Jk2PYs5AviBqdAg2OChvh1VuqQ0f9+QfEXQuy/VBAJxr46EClPEg4gmbapJ6L4yHSL+nur6FTJOhNGMmACpH1RgQ"
        + "cjj9DfXIji3Bxxil00k0KvlaYYbWjincQv1zHVA0oQS2X6OvOaQiQaWfiddvcGB33+9Oi7Oesq7Q96cs2CI35uHr"
        + "DdC4KmFmxbOj9eQr0Tdyq/PNaTMTM50+eC9EH6x/OdFdKAeG2HQj+yne9bwTENqfotRKuFIgj7V51U7B4646d3+7"
        + "XhuFikRdQTU="

    private func decodeBuffer(_ b64: String) throws -> ByteBuffer {
        let data = try XCTUnwrap(Data(base64Encoded: b64))
        var buffer = ByteBufferAllocator().buffer(capacity: data.count)
        buffer.writeContiguousBytes(data)
        return buffer
    }

    func testRealRSASHA512SignatureVerifies() throws {
        let hostKey = try NIOSSHPublicKey(openSSHPublicKey: Self.hostKeyOpenSSHString)
        var sigBuf = try self.decodeBuffer(Self.signatureBlob512B64)
        let sig = try XCTUnwrap(try sigBuf.readSSHSignature())
        let h = try self.decodeBuffer(Self.exchangeHashB64)

        // The host key parses as .rsaSHA256 (ssh-rsa blob); the rsa-sha2-512 signature drives
        // SHA-512 via the verify-side cross-tag fix. The ByteBuffer overload hashes the same
        // H bytes as the KEX-path Digest overload, so it is wire-equivalent for this vector.
        XCTAssertTrue(hostKey.isValidSignature(sig, for: h))
    }

    func testRealRSASHA256SignatureVerifies() throws {
        let hostKey = try NIOSSHPublicKey(openSSHPublicKey: Self.hostKeyOpenSSHString)
        var sigBuf = try self.decodeBuffer(Self.signatureBlob256B64)
        let sig = try XCTUnwrap(try sigBuf.readSSHSignature())
        let h = try self.decodeBuffer(Self.exchangeHashB64)

        XCTAssertTrue(hostKey.isValidSignature(sig, for: h))
    }

    /// Exercise the EXACT production KEX Digest overload with the real vector (the live host-key
    /// verify path at EllipticCurveKeyExchange.swift:161).
    func testRealRSASHA512SignatureVerifiesViaDigestOverload() throws {
        let hostKey = try NIOSSHPublicKey(openSSHPublicKey: Self.hostKeyOpenSSHString)
        var sigBuf = try self.decodeBuffer(Self.signatureBlob512B64)
        let sig = try XCTUnwrap(try sigBuf.readSSHSignature())
        let hBytes = Array(try XCTUnwrap(Data(base64Encoded: Self.exchangeHashB64)))
        let digest = RawExchangeHashDigest(bytes: hBytes)

        XCTAssertTrue(hostKey.isValidSignature(sig, for: digest))
    }

    func testRealRSASHA256SignatureVerifiesViaDigestOverload() throws {
        let hostKey = try NIOSSHPublicKey(openSSHPublicKey: Self.hostKeyOpenSSHString)
        var sigBuf = try self.decodeBuffer(Self.signatureBlob256B64)
        let sig = try XCTUnwrap(try sigBuf.readSSHSignature())
        let hBytes = Array(try XCTUnwrap(Data(base64Encoded: Self.exchangeHashB64)))
        let digest = RawExchangeHashDigest(bytes: hBytes)

        XCTAssertTrue(hostKey.isValidSignature(sig, for: digest))
    }

    func testRSASHA512SignatureRejectsTamperedExchangeHash() throws {
        let hostKey = try NIOSSHPublicKey(openSSHPublicKey: Self.hostKeyOpenSSHString)
        var sigBuf = try self.decodeBuffer(Self.signatureBlob512B64)
        let sig = try XCTUnwrap(try sigBuf.readSSHSignature())

        // Flip a single byte of H → must fail verification.
        var data = try XCTUnwrap(Data(base64Encoded: Self.exchangeHashB64))
        data[0] ^= 0x01
        var tampered = ByteBufferAllocator().buffer(capacity: data.count)
        tampered.writeContiguousBytes(data)

        XCTAssertFalse(hostKey.isValidSignature(sig, for: tampered))
    }

    func testRSASHA256SignatureRejectsTamperedExchangeHash() throws {
        let hostKey = try NIOSSHPublicKey(openSSHPublicKey: Self.hostKeyOpenSSHString)
        var sigBuf = try self.decodeBuffer(Self.signatureBlob256B64)
        let sig = try XCTUnwrap(try sigBuf.readSSHSignature())

        var data = try XCTUnwrap(Data(base64Encoded: Self.exchangeHashB64))
        data[10] ^= 0x80
        var tampered = ByteBufferAllocator().buffer(capacity: data.count)
        tampered.writeContiguousBytes(data)

        XCTAssertFalse(hostKey.isValidSignature(sig, for: tampered))
    }

    /// Negative: the rsa-sha2-512 signature must NOT verify if interpreted as rsa-sha2-256
    /// (wrong inner hash). Re-frames the committed 512 raw bytes under the 256 algorithm name
    /// and asserts rejection — pins that the signature *variant* tag selects the hash.
    func testRSASignatureVariantTagSelectsHash() throws {
        let hostKey = try NIOSSHPublicKey(openSSHPublicKey: Self.hostKeyOpenSSHString)

        // Re-read the 512 blob to extract its raw signature bytes, then re-frame under 256.
        var orig = try self.decodeBuffer(Self.signatureBlob512B64)
        _ = orig.readSSHString()  // skip "rsa-sha2-512"
        let rawSig = try XCTUnwrap(orig.readSSHString())

        var reframed = ByteBufferAllocator().buffer(capacity: rawSig.readableBytes + 32)
        reframed.writeSSHString("rsa-sha2-256".utf8)
        var rawSigCopy = rawSig
        reframed.writeSSHString(&rawSigCopy)
        let mislabeled = try XCTUnwrap(try reframed.readSSHSignature())

        let h = try self.decodeBuffer(Self.exchangeHashB64)
        // The 512 signature evaluated with SHA-256 inner hash must fail.
        XCTAssertFalse(hostKey.isValidSignature(mislabeled, for: h))
    }

    // MARK: - 2048-bit vectors on NIOSSHRSAPublicKey, one signature with a leading zero byte

    /// PKCS#1 `RSAPublicKey` DER of a 2048-bit key OpenSSL generated for this test only; its private half
    /// was deleted. Signatures: `openssl dgst -sha256|-sha512 -sign <key> <message>`, each re-verified with
    /// `openssl dgst -verify` ("Verified OK") before being committed. The message was chosen so that the
    /// SHA-256 signature starts with a zero byte, which an SSH peer may send stripped.
    static let leadingZeroKeyDERB64 =
        "MIIBCgKCAQEAvmS4Tt7dhznt2N5lHiwrY7eBRdWoGbSvQFrvipPJQKxkeA65Z38OtCRP2P/pmQnd4EkecI57ZL/Q"
        + "nFFGsPrsyQ5/Hdg8PrbHSXRu2a8FipvS4Wd/wG6tBKm7TN+7QURSqA3woqkoQ7q/6Pvq+fNQapqRylQoYdfWePsn"
        + "hvqI4C8Wd/VZY/edXtDZ/BXeKs65etm32ynHvGhuuKcAzCaM2Ie03SvVWdw5f3CGKrWQofiB8ZLlfO2QhhEaHP9W"
        + "Fm54AmgpGn3oAeRktVzVpzkhavpKfrvtMh05N1oNxNsx99sAPc+vAehWOkGaJeYQachMZ5h5PB/Jmt63i+AwLmHU"
        + "vwIDAQAB"

    static let leadingZeroMessage = "nio-ssh rsa leading-zero vector 1264"

    /// The 256-byte RSASSA-PKCS1-v1_5 SHA-256 signature; its first byte is 0x00.
    static let leadingZeroSignature256B64 =
        "AL32wVkq+tzlnXpjv7XZdNqHHtIt8TR5g449D89/Mli82mQBU+NRo5iORJ4Q0l5c4dcvhkuuhcpIG+Ro6XyiXrVy"
        + "wxVdFGaUyfnoeYGWzsJZltweW6FUDmzswhmS/OBorY0ZrNFgC7VzXkVHzdMUYECKBnHEiPF4krn8zFmNiie4Y4iH"
        + "AInlXtF+2W9XL6qrQnG+pkCcQ9En6KESeBF29pQ5UX+HhhAzeSh7Ae34OoHZNme7uf/cFGlHZMr7yeLhwI4IlBoj"
        + "l2Btb8Na935YJI7mQrpyIBLP/rS1Bb5dEkcuayEab4+33GaddfTzFY4Exv9Pq3oFcM+3Xw9JdWBp8Q=="

    /// The RSASSA-PKCS1-v1_5 SHA-512 signature over the same message.
    static let leadingZeroSignature512B64 =
        "QAYBSS3GOvXgmz5hZp7jshuLG7NccMAjfnQ+PhkBwps+v96XDa4f3FDCEHjXHvv8rdjSkjBFeUjmkeHkNQvP7XtX"
        + "RKOeH+EZCCSpd8JNf0Zn3j+FR0wV6wdEVPCX81cAxB/Ozr4cwq/A7TS4dBnfuZaZVXWDSORzVbNPAjCqNSpoy5rd"
        + "olBtUFy+wyJA2R9ekMqVWWznOaG75w5efi5ItYQioBwvW7WZFaDhd71YMFn9ZKRKUt0KIIWEoXfD+ZHXF+Vwhny0"
        + "JhphTB867HFQS4uLMxGy/VhWtBGk1B/hZCXtrQSkwE1oB1ogD8YLM9gbdO9CL6zuFAiCyQI3UO4qRw=="

    private func leadingZeroKey() throws -> NIOSSHRSAPublicKey {
        try NIOSSHRSAPublicKey(pkcs1DERRepresentation: try XCTUnwrap(Data(base64Encoded: Self.leadingZeroKeyDERB64)))
    }

    func testFixedSHA256SignatureWithLeadingZeroVerifiesFullAndStripped() throws {
        let key = try self.leadingZeroKey()
        XCTAssertEqual(key.modulusBitCount, 2048)
        let signature = try XCTUnwrap(Data(base64Encoded: Self.leadingZeroSignature256B64))
        XCTAssertEqual(signature.count, 256)
        XCTAssertEqual(signature.first, 0x00)
        let message = Data(Self.leadingZeroMessage.utf8)

        XCTAssertTrue(key.isValidSignature(signature, for: message, hash: .sha256))
        // Stripped of its zero byte, the signature is left-padded back to the modulus length.
        XCTAssertTrue(key.isValidSignature(signature.dropFirst(), for: message, hash: .sha256))
        XCTAssertFalse(key.isValidSignature(signature, for: message, hash: .sha512))
        XCTAssertFalse(key.isValidSignature(signature.dropFirst(), for: Data("tampered".utf8), hash: .sha256))
        // Longer than the modulus: refused, never truncated.
        XCTAssertFalse(key.isValidSignature([0x00] + signature, for: message, hash: .sha256))
    }

    func testFixedSHA512SignatureVerifiesOnlyAsSHA512() throws {
        let key = try self.leadingZeroKey()
        let signature = try XCTUnwrap(Data(base64Encoded: Self.leadingZeroSignature512B64))
        let message = Data(Self.leadingZeroMessage.utf8)

        XCTAssertTrue(key.isValidSignature(signature, for: message, hash: .sha512))
        XCTAssertFalse(key.isValidSignature(signature, for: message, hash: .sha256))
    }
}
