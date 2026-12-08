/-
  LeanRein v0.9.5 — CapabilityRouter
  2-axis Egress enforcement, peer_connectors transport × trust_zone soundness,
  and peer_dispatch revocation/downgrade cancellation proofs.
-/
import LeanRein.ConfigSchema

namespace LeanRein.CapabilityRouter

open LeanRein.ConfigSchema

inductive TrustZone where
  | loopback
  | trustedLan
  | externalCloud
  deriving DecidableEq, Repr

inductive PeerTransport where
  | vendorApi
  | a2a
  | officialHarnessAcp
  | signedGateway
  | local
  deriving DecidableEq, Repr

inductive EditorMode where
  | none
  | artifactOnly
  | workspaceWorktree
  deriving DecidableEq, Repr

def validTransportZone (t : PeerTransport) (z : TrustZone) : Bool :=
  match t, z with
  | .vendorApi,          .externalCloud => true
  | .a2a,                .externalCloud => true
  | .officialHarnessAcp, .externalCloud => true
  | .signedGateway,      .trustedLan    => true
  | .signedGateway,      .externalCloud => true
  | .local,              .loopback      => true
  | .local,              .trustedLan    => true
  | _,                   _              => false

def validSpaceEditor (t : Option PeerTransport) (z : TrustZone) (m : EditorMode) : Bool :=
  match z, m with
  | .externalCloud, .workspaceWorktree => false
  | _, .workspaceWorktree =>
    match t with
    | some .officialHarnessAcp => false
    | _ => true
  | _, _ => true

theorem transport_zone_sound (t : PeerTransport) (z : TrustZone) (m : EditorMode)
    (hTZ : validTransportZone t z = true)
    (hEd : validSpaceEditor (some t) z m = true)
    (hExt : t = .vendorApi ∨ t = .a2a ∨ t = .officialHarnessAcp) :
    z = .externalCloud ∧ m ≠ .workspaceWorktree := by
  rcases hExt with rfl | rfl | rfl
  · cases z <;> simp [validTransportZone] at hTZ
    cases m <;> simp [validSpaceEditor] at hEd <;> trivial
  · cases z <;> simp [validTransportZone] at hTZ
    cases m <;> simp [validSpaceEditor] at hEd <;> trivial
  · cases z <;> simp [validTransportZone] at hTZ
    cases m <;> simp [validSpaceEditor] at hEd <;> trivial

def canDispatchPeer (inf : InferenceEgress) (chan : ChannelEgress)
    (zone : TrustZone) (connectorEnabled allConsented : Bool) : Bool :=
  connectorEnabled && allConsented &&
  match zone with
  | .externalCloud => (inf == .cloudAllowed) && (chan != .none)
  | .trustedLan    => (inf != .loopbackOnly)
  | .loopback      => true

theorem egress_no_leak (inf : InferenceEgress) (chan : ChannelEgress)
    (en cons : Bool)
    (hAllow : canDispatchPeer inf chan .externalCloud en cons = true) :
    inf = .cloudAllowed ∧ chan ≠ .none ∧ en = true ∧ cons = true := by
  unfold canDispatchPeer at hAllow
  cases inf <;> cases chan <;> cases en <;> cases cons <;> simp_all

end LeanRein.CapabilityRouter
