//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2020 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//
import NIOCore

/// The user authentication modes available at this point in time.
///
/// User authentication in SSH proceeds in a dynamic fashion, and it is possible to require multiple forms
/// of authentication sequentially, or to be able to accept one of many forms.
public struct NIOSSHAvailableUserAuthenticationMethods: OptionSet, Sendable {
    public var rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    /// Public key authentication is acceptable.
    public static let publicKey: NIOSSHAvailableUserAuthenticationMethods = .init(rawValue: 1 << 0)

    /// Password-based authentication is acceptable.
    public static let password: NIOSSHAvailableUserAuthenticationMethods = .init(rawValue: 1 << 1)

    /// Host-based authentication is acceptable.
    public static let hostBased: NIOSSHAvailableUserAuthenticationMethods = .init(rawValue: 1 << 2)

    /// RFC 4256 keyboard-interactive authentication is acceptable.
    public static let keyboardInteractive: NIOSSHAvailableUserAuthenticationMethods = .init(rawValue: 1 << 3)

    /// A short-hand for all server-advertisable authentication types.
    ///
    /// - Note: `keyboardInteractive` is intentionally excluded: this fork only implements the
    ///   client side of RFC 4256, so a server must not advertise it. Clients still offer
    ///   keyboard-interactive explicitly via their auth delegate regardless of this set.
    public static let all: NIOSSHAvailableUserAuthenticationMethods = [.publicKey, .password, .hostBased]
}

extension NIOSSHAvailableUserAuthenticationMethods {
    internal init(_ message: SSHMessage.UserAuthFailureMessage) {
        self = .init()

        for message in message.authentications {
            switch message {
            case "publickey":
                self.insert(.publicKey)
            case "password":
                self.insert(.password)
            case "hostbased":
                self.insert(.hostBased)
            case "keyboard-interactive":
                self.insert(.keyboardInteractive)
            default:
                // This is an unknown method, which we ignore.
                break
            }
        }
    }

    internal var strings: [Substring] {
        guard self != .init() else {
            return []
        }

        // We need an array.
        var methods = [Substring]()
        methods.reserveCapacity(3)

        if self.contains(.password) {
            methods.append("password")
        }
        if self.contains(.publicKey) {
            methods.append("publickey")
        }
        if self.contains(.hostBased) {
            methods.append("hostbased")
        }
        if self.contains(.keyboardInteractive) {
            methods.append("keyboard-interactive")
        }

        return methods
    }
}

extension NIOSSHAvailableUserAuthenticationMethods: Hashable {}

/// A specific request for user authentication. This type is the one observed from the server side. The
/// associated client side type is ``NIOSSHUserAuthenticationOffer``.
public struct NIOSSHUserAuthenticationRequest: Sendable {
    /// The username for which the client would like to authenticate.
    public var username: String

    /// The specific authentication request.
    public var request: Request

    public init(username: String, serviceName: String, request: Request) {
        self.username = username
        self.request = request
    }
}

extension NIOSSHUserAuthenticationRequest {
    /// ``NIOSSHUserAuthenticationRequest/Request-swift.enum`` describes the kind of authentication attempt the client is making.
    public enum Request: Sendable {
        /// The client would like to perform public key authentication.
        case publicKey(PublicKey)

        /// The client would like to perform password authentication.
        case password(Password)

        /// The client would like to perform host-based authentication.
        ///
        /// This method is currently unsupported by ``NIOSSH``.
        case hostBased(HostBased)

        /// The client believes it does not need authentication.
        case none
    }
}

extension NIOSSHUserAuthenticationRequest.Request {
    /// Information provided by the client when attempting to perform a public-key authentication.
    public struct PublicKey: Sendable {
        /// The user's public key.
        public var publicKey: NIOSSHPublicKey

        public init(publicKey: NIOSSHPublicKey) {
            self.publicKey = publicKey
        }
    }

    /// Information provided by the client when attempting to perform password-based authentication.
    public struct Password: Sendable {
        /// The user's password.
        public var password: String

        public init(password: String) {
            self.password = password
        }
    }

    /// Information provided by the client when attempting to perform host-based authentication.
    ///
    /// This method is currently unsupported by ``NIOSSH``.
    public struct HostBased: Sendable {
        init() {
            fatalError("PublicKeyRequest is currently unimplemented")
        }
    }
}

extension NIOSSHUserAuthenticationRequest: Hashable {}

extension NIOSSHUserAuthenticationRequest.Request: Hashable {}

extension NIOSSHUserAuthenticationRequest.Request.PublicKey: Hashable {}

extension NIOSSHUserAuthenticationRequest.Request.Password: Hashable {}

extension NIOSSHUserAuthenticationRequest.Request.HostBased: Hashable {}

/// A specific offer of user authentication. This type is the one used on the client side. The
/// associated server side type is ``NIOSSHUserAuthenticationRequest``.
public struct NIOSSHUserAuthenticationOffer: Sendable {
    /// The username for which the client would like to authenticate.
    public var username: String

    /// The specific authentication offer.
    public var offer: Offer

    public init(username: String, serviceName: String, offer: Offer) {
        self.username = username
        self.offer = offer
    }
}

extension NIOSSHUserAuthenticationOffer {
    /// ``NIOSSHUserAuthenticationOffer/Offer-swift.enum`` describes the kind of authentication offer the client is making.
    public enum Offer: Sendable {
        /// The client would like to perform private key authentication.
        case privateKey(PrivateKey)

        /// The client would like to perform password authentication.
        case password(Password)

        /// The client would like to perform RFC 4256 keyboard-interactive authentication.
        case keyboardInteractive(KeyboardInteractive)

        /// The client would like to perform host-based authentication.
        ///
        /// This method is currently unsupported by ``NIOSSH``.
        case hostBased(HostBased)

        /// The client believes it does not need authentication.
        case none
    }
}

extension NIOSSHUserAuthenticationOffer.Offer {
    /// Information provided by the client when attempting to perform private key authentication.
    public struct PrivateKey: Sendable {
        /// What produces the signature: a private key held in memory, or an external signer.
        internal enum Source: Sendable {
            case key(NIOSSHPrivateKey)
            case signer(any NIOSSHUserAuthenticationSigner)
        }

        internal var source: Source

        /// The client's public key.
        ///
        /// This is sent to the server.
        public var publicKey: NIOSSHPublicKey

        /// Offers a key held in memory. The request carries its signature at once.
        public init(privateKey: NIOSSHPrivateKey) {
            self.source = .key(privateKey)
            self.publicKey = privateKey.publicKey
        }

        /// Offers a certificate whose private half is held in memory. The request carries its signature at once.
        public init(privateKey: NIOSSHPrivateKey, certifiedKey: NIOSSHCertifiedPublicKey) {
            self.source = .key(privateKey)
            self.publicKey = NIOSSHPublicKey(certifiedKey)
        }

        /// Offers a key whose private half lives elsewhere, such as in an agent.
        ///
        /// The client first asks the server whether it would accept `publicKey`, without a signature.
        /// `signer` is called only after the server answers `SSH_MSG_USERAUTH_PK_OK` for that key.
        public init(publicKey: NIOSSHPublicKey, signer: some NIOSSHUserAuthenticationSigner) {
            self.source = .signer(signer)
            self.publicKey = publicKey
        }
    }

    /// Information provided by the client when attempting to perform password-based authentication.
    public struct Password: Sendable {
        /// The client's password.
        public var password: String

        public init(password: String) {
            self.password = password
        }
    }

    /// Information provided by the client when attempting to perform RFC 4256
    /// keyboard-interactive authentication.
    ///
    /// The actual challenge responses are produced lazily, per `INFO_REQUEST` round, via
    /// ``NIOSSHClientUserAuthenticationDelegate/respondToKeyboardInteractiveChallenge(name:instruction:prompts:responsePromise:)``.
    public struct KeyboardInteractive: Sendable {
        /// The comma-separated submethods string sent in the initial
        /// `SSH_MSG_USERAUTH_REQUEST` (RFC 4256 ยง3.1). Defaults to empty,
        /// meaning "server chooses".
        public var submethods: String

        public init(submethods: String = "") {
            self.submethods = submethods
        }
    }

    /// Information provided by the client when attempting to perform host-based authentication.
    ///
    /// This method is currently unsupported by ``NIOSSH``.
    public struct HostBased: Sendable {
        init() {
            fatalError("PublicKeyRequest is currently unimplemented")
        }
    }
}

extension SSHMessage.UserAuthRequestMessage {
    /// RFC 8332 §3.3: prefer rsa-sha2-512, then rsa-sha2-256. Returns nil when the
    /// server advertised no usable RSA SHA-2 algorithm (caller keeps current variant).
    static func preferredRSAIsSHA512(serverSignatureAlgorithms: [Substring]?) -> Bool? {
        guard let algs = serverSignatureAlgorithms else { return nil }
        if algs.contains("rsa-sha2-512") { return true }
        if algs.contains("rsa-sha2-256") { return false }
        return nil
    }

    init(
        request: NIOSSHUserAuthenticationOffer,
        sessionID: ByteBuffer,
        serverSignatureAlgorithms: [Substring]? = nil
    ) throws {
        // We only ever ask for the ssh-connection service.
        self.username = request.username
        self.service = "ssh-connection"

        switch request.offer {
        case .privateKey(let privateKeyRequest):
            let offeredPrivateKey: NIOSSHPrivateKey
            switch privateKeyRequest.source {
            case .key(let key):
                offeredPrivateKey = key
            case .signer(let signer):
                // A signer-backed offer is a query first: the signer is asked only after PK_OK.
                var publicKey = privateKeyRequest.publicKey
                if let raw = publicKey.rsaKeyAndIsSHA512,
                    let wantSHA512 = Self.preferredRSAIsSHA512(serverSignatureAlgorithms: serverSignatureAlgorithms),
                    wantSHA512 != raw.isSHA512
                {
                    publicKey = NIOSSHPublicKey(backingKey: wantSHA512 ? .rsaSHA512(raw.key) : .rsaSHA256(raw.key))
                }
                self.method = .publicKey(.known(key: publicKey, signature: nil))
                self.querySigner = QuerySigner(signer: signer)
                return
            }
            // Pick the RSA variant from server-sig-algs (conservative when absent).
            // Only re-wrap a plain (non-certificate) RSA key: a certificate carries its
            // own public-key structure that must be preserved on the wire (C3 paths).
            var privateKey = offeredPrivateKey
            var publicKey = privateKeyRequest.publicKey
            if case .certified = publicKey.backingKey {
                // Certificate-backed offer: keep the offered key as-is.
            } else if let raw = privateKey.rsaKeyAndIsSHA512,
                let wantSHA512 = Self.preferredRSAIsSHA512(serverSignatureAlgorithms: serverSignatureAlgorithms),
                wantSHA512 != raw.isSHA512
            {
                privateKey =
                    wantSHA512
                    ? NIOSSHPrivateKey(rsaSHA512Key: raw.key)
                    : NIOSSHPrivateKey(rsaSHA256Key: raw.key)
                publicKey = privateKey.publicKey  // reflects the chosen variant's algorithm name
            }
            let dataToSign = UserAuthSignablePayload(
                sessionIdentifier: sessionID,
                userName: self.username,
                serviceName: self.service,
                publicKey: publicKey
            )
            let signature = try privateKey.sign(dataToSign)
            self.method = .publicKey(.known(key: publicKey, signature: signature))
        case .password(let passwordRequest):
            self.method = .password(passwordRequest.password)
        case .keyboardInteractive(let kbdRequest):
            self.method = .keyboardInteractive(kbdRequest.submethods)
        case .hostBased:
            fatalError("Unsupported")
        case .none:
            self.method = .none
        }
    }
}

/// The outcome of a user authentication attempt.
public enum NIOSSHUserAuthenticationOutcome: Sendable {
    /// The authentication attempt succeeded and the client is authenticated.
    case success

    /// The authentication attempt partially succeeded, but additional authentication is required.
    ///
    /// The additional authentication requirements are described in `remainingMethods`.
    case partialSuccess(remainingMethods: NIOSSHAvailableUserAuthenticationMethods)

    /// The authentication attempt failed.
    case failure
}

enum NIOSSHUserAuthenticationResponseMessage {
    case success
    case failure(SSHMessage.UserAuthFailureMessage)
    case publicKeyOK(SSHMessage.UserAuthPKOKMessage)
    case disconnect(SSHMessage.DisconnectMessage)
}

extension NIOSSHUserAuthenticationResponseMessage {
    init(_ outcome: NIOSSHUserAuthenticationOutcome, supportedMethods: NIOSSHAvailableUserAuthenticationMethods) {
        switch outcome {
        case .success:
            self = .success
        case .partialSuccess(remainingMethods: let remaining):
            let message = SSHMessage.UserAuthFailureMessage(authentications: remaining.strings, partialSuccess: true)
            self = .failure(message)
        case .failure:
            let message = SSHMessage.UserAuthFailureMessage(
                authentications: supportedMethods.strings,
                partialSuccess: false
            )
            self = .failure(message)
        }
    }
}
