//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import NIOConcurrencyHelpers
import NIOCore

/// Signs a publickey user authentication request with a key whose private half is not held by ``NIOSSH``,
/// such as a key in an agent.
///
/// Offer such a key with ``NIOSSHUserAuthenticationOffer/Offer-swift.enum/PrivateKey/init(publicKey:signer:)``.
/// The client first asks the server whether it would accept the key, without a signature (RFC 4252 §7).
/// The signer is called only after the server answers `SSH_MSG_USERAUTH_PK_OK` for that key.
public protocol NIOSSHUserAuthenticationSigner: Sendable {
    /// Signs `payload`, the RFC 4252 §7 signed data already serialized, as `algorithm` with the key
    /// behind `publicKey`.
    ///
    /// There is no deadline: when the connection closes, the task running this call is cancelled and
    /// its result is dropped. A thrown error, a signature that does not verify against `publicKey`, or
    /// a signature of another algorithm sends nothing; the client asks its delegate for the next offer.
    func sign(payload: ByteBuffer, algorithm: String, publicKey: NIOSSHPublicKey) async throws -> NIOSSHSignature
}

/// One sign in flight for a publickey offer. It settles exactly once: with the signer's result, or as
/// cancelled when the connection closes first. A result that arrives after that is dropped without
/// touching the event loop.
final class PendingUserAuthSign: Sendable {
    enum Outcome: Sendable {
        case signed(NIOSSHSignature)
        case failed
        case cancelled
    }

    private struct State {
        var task: Task<Void, Never>?
        var settled = false
        var closed = false
    }

    private let promise: EventLoopPromise<Outcome>
    private let state: NIOLockedValueBox<State>

    var futureResult: EventLoopFuture<Outcome> { self.promise.futureResult }

    /// Whether the connection closed after this sign started, even when the sign settled first.
    var isClosed: Bool { self.state.withLockedValue { $0.closed } }

    /// Whether the sign has its outcome: the signer's result, or cancelled.
    var isSettled: Bool { self.state.withLockedValue { $0.settled } }

    init(on loop: EventLoop, operation: @escaping @Sendable () async throws -> NIOSSHSignature) {
        let promise = loop.makePromise(of: Outcome.self)
        let state = NIOLockedValueBox(State())
        self.promise = promise
        self.state = state
        let task = Task {
            let outcome: Outcome
            do {
                outcome = .signed(try await operation())
            } catch {
                outcome = .failed
            }
            Self.settle(outcome, promise: promise, state: state)
        }
        state.withLockedValue { state in
            if !state.settled {
                state.task = task
            }
        }
    }

    /// Ends the sign because the connection closed. Call on the event loop.
    func cancel() {
        let task = self.state.withLockedValue { state -> Task<Void, Never>?? in
            state.closed = true
            guard !state.settled else { return nil }
            state.settled = true
            defer { state.task = nil }
            return .some(state.task)
        }
        guard let task else { return }
        task?.cancel()
        self.promise.succeed(.cancelled)
    }

    private static func settle(_ outcome: Outcome, promise: EventLoopPromise<Outcome>, state: NIOLockedValueBox<State>)
    {
        let first = state.withLockedValue { state -> Bool in
            guard !state.settled else { return false }
            state.settled = true
            state.task = nil
            return true
        }
        if first {
            promise.succeed(outcome)
        }
    }
}
