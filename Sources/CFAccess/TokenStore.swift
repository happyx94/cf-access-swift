import Foundation

/// Keeps sign-in tokens per host. Hosts arrive in lower case without a trailing dot.
///
/// It must be safe to call from any thread, and cheap, since every request reads it. A stored token is as good as
/// a sign-in until it expires, so keep a persistent store private (the Keychain on Apple platforms).
public protocol TokenStore: Sendable {
    func token(for host: String) -> AccessToken?
    func setToken(_ token: AccessToken, for host: String)
    func removeToken(for host: String)
}

/// The default store: tokens live in memory and are gone when the process exits.
public final class MemoryTokenStore: TokenStore {
    private let tokens = Locked<[String: AccessToken]>([:])

    public init() {}

    public func token(for host: String) -> AccessToken? {
        tokens.withLock { $0[host] }
    }

    public func setToken(_ token: AccessToken, for host: String) {
        tokens.withLock { $0[host] = token }
    }

    public func removeToken(for host: String) {
        tokens.withLock { _ = $0.removeValue(forKey: host) }
    }

    /// Forgets every token.
    public func removeAll() {
        tokens.withLock { $0.removeAll() }
    }
}
