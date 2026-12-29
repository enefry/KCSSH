import Foundation

/// A hint for listing public identities only. Signing always runs the regular policy checks.
public enum AgentKeySelection: Sendable, Equatable {
    case all
    case linked(Set<PolicyKey>)
    case server(Set<String>)
}
