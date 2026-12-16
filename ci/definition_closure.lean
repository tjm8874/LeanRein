import Lean
-- Appended to imports in a trusted Lake project. The initial environment is
-- the compiled target. No proof terms or source positions enter the digest.
open Lean

private partial def lockExpr : Expr → Json
  | .app f x => .arr #["app", lockExpr f, lockExpr x]
  | .lam _ t e b => .arr #["lam", toJson (reprStr b), lockExpr t, lockExpr e]
  | .forallE _ t e b => .arr #["all", toJson (reprStr b), lockExpr t, lockExpr e]
  | .letE _ t v e d => .arr #["let", lockExpr t, lockExpr v, lockExpr e, toJson d]
  | .proj n i e => .arr #["proj", toJson n.toString, toJson i, lockExpr e]
  | .mdata _ e => lockExpr e
  | e => .arr #["atom", toJson (reprStr e)]

private def lockGraph (mods : Array Name) (targets : Array (String × Name)) : MetaM Unit := do
  let env ← getEnv
  let mut owned : NameSet := {}
  for mod in mods do
    let some idx := env.getModuleIdx? mod | throwError "missing module {mod}"
    for n in env.header.moduleData[idx.toNat]!.constNames do
      owned := owned.insert n
  for (label, mod) in targets do
    let some idx := env.getModuleIdx? mod | throwError "missing module {mod}"
    let hits := env.header.moduleData[idx.toNat]!.constNames.filter fun n =>
      (n.toString == label || n.toString.endsWith ("." ++ label)) &&
      (env.find? n).any (fun c => c.isTheorem)
    unless hits.size == 1 do throwError "ambiguous or missing theorem {label}"
    let mut todo := hits
    let mut seen : NameSet := {}
    while !todo.isEmpty do
      let n := todo.back!
      todo := todo.pop
      if seen.contains n || !owned.contains n then continue
      seen := seen.insert n
      let some c := env.find? n | throwError "missing declaration {n}"
      todo := todo ++ c.type.getUsedConstants
      let payload ← match c with
        | .defnInfo d =>
          todo := todo ++ d.value.getUsedConstants
          pure (Json.arr #["def", lockExpr d.value])
        | .inductInfo d =>
          todo := todo ++ d.ctors.toArray ++ d.all.toArray
          pure (Json.arr #["ind", toJson (d.ctors.map Name.toString), toJson d.numParams])
        | .ctorInfo d => pure (Json.arr #["ctor", toJson d.cidx])
        | .thmInfo _ => pure (Json.str "theorem")
        | .recInfo d =>
          let mut rules := #[]
          for rule in d.rules do
            todo := todo ++ rule.rhs.getUsedConstants
            rules := rules.push (lockExpr rule.rhs)
          pure (Json.arr #["rec", Json.arr rules])
        | _ => throwError "unsupported local dependency {n}"
      IO.println ("LOCK_ROW " ++ (Json.arr #[toJson label, toJson n.toString,
        lockExpr c.type, payload]).compress)
