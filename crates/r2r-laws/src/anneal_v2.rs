//! Profile v2 (`V2Memory`) google/anneal bundle emission, MIR branch budget
//! preflight, and profile-aware Receipt Schema v3 auditing.
//!
//! ## Verified `Anneal.MirSymExec.V2` Rust Subset (`cargo-anneal 0.2.0-alpha.17`)
//! `emit_v2_spec_lean` and `emit_v2_proof_lean` discharge `UnitTheoremV2`
//! universally over `∀ q : Query, ValidEntryArgsV2 body q → ...` (arbitrary
//! symbolic `q.callerMem`) using `Anneal.MirSymExec.V2` (`symExecTreeV2` +
//! `symExecTreeV2_sound` + `spec_and_behaviorV2_of_exec_eq`).
//! - **Supported root signatures:** single-body `#![no_std]` `#![forbid(unsafe_code)]`
//!   roots `pub fn root() -> u64` (0-arg) or `pub fn root(buf: &[u8]) -> u64`
//!   (1-arg shared byte slice) returning `1u64` on all valid inputs.
//! - **Supported Rust constructs:** structs + field projections, explicit fixed
//!   array literals `[a, b, ...]` + constant indexing, tuples, borrowed `&[u8]`
//!   slice parameter + `slice::len` (including branching on `buf.len()` comparisons),
//!   `to_le_bytes` / `from_le_bytes` / `to_be_bytes` / `from_be_bytes`, scalar
//!   arithmetic/bitwise/comparisons/casts, `if`, and `match`.
//! - **Excluded in `0.2.0-alpha.17` `MirSymExec.V2`:** array repeat `[x; N]`
//!   (`.repeat_`), local stack borrows `&local`/`&mut local`, `slice::split_at`,
//!   and `Option` aggregates (`checked_add`).

use crate::anneal::{
    parse_and_audit_receipt_v3, AnnealProfile, ReceiptAudit, ReceiptV3,
};

/// Conservative MIR branch/control-flow budget for single-body Anneal proof units.
pub const MAX_LEAN_REC_BRANCHES: usize = 128;

/// Estimate MIR control-flow / boolean branch count (`if`, `match`, `while`,
/// `for`, `&&`, `||`, `?`) while skipping comments, strings, and char literals.
pub fn estimate_mir_branch_budget(rust_source: &str) -> usize {
    let bytes = rust_source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut count = 0usize;
    while i < len {
        let b = bytes[i];
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2; while i < len && bytes[i] != b'\n' { i += 1; } continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2; let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' { depth += 1; i += 2; }
                else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' { depth -= 1; i += 2; }
                else { i += 1; }
            }
            continue;
        }
        if (b == b'r' || (b == b'b' && i + 1 < len && bytes[i + 1] == b'r')) && !is_ident_before(bytes, i) {
            let (mut j, mut hashes) = (if b == b'b' { i + 2 } else { i + 1 }, 0usize);
            while j < len && bytes[j] == b'#' { hashes += 1; j += 1; }
            if j < len && bytes[j] == b'"' { i = skip_raw_str(bytes, j + 1, hashes); continue; }
        }
        if b == b'b' && i + 1 < len && bytes[i + 1] == b'"' && !is_ident_before(bytes, i) { i = skip_quoted(bytes, i + 2, b'"'); continue; }
        if b == b'"' { i = skip_quoted(bytes, i + 1, b'"'); continue; }
        if b == b'b' && i + 1 < len && bytes[i + 1] == b'\'' && !is_ident_before(bytes, i) { i = try_skip_char(bytes, i + 1).unwrap_or(i + 2); continue; }
        if b == b'\'' { i = try_skip_char(bytes, i).unwrap_or(i + 1); continue; }
        if (b == b'&' && i + 1 < len && bytes[i + 1] == b'&') || (b == b'|' && i + 1 < len && bytes[i + 1] == b'|') { count += 1; i += 2; continue; }
        if b == b'?' { count += 1; i += 1; continue; }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i; i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
            if matches!(&rust_source[start..i], "if" | "match" | "while" | "for") { count += 1; }
            continue;
        }
        i += 1;
    }
    count
}

fn is_ident_before(bytes: &[u8], idx: usize) -> bool {
    idx > 0 && (bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_')
}

fn skip_quoted(bytes: &[u8], mut i: usize, quote: u8) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\\' { i = (i + 2).min(bytes.len()); }
        else if bytes[i] == quote { return i + 1; } else { i += 1; }
    }
    bytes.len()
}
fn skip_raw_str(bytes: &[u8], mut i: usize, hashes: usize) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut m = 0usize;
            while m < hashes && i + 1 + m < bytes.len() && bytes[i + 1 + m] == b'#' { m += 1; }
            if m == hashes { return i + 1 + hashes; }
        }
        i += 1;
    }
    bytes.len()
}
fn try_skip_char(bytes: &[u8], q: usize) -> Option<usize> {
    let i = q + 1;
    if i >= bytes.len() { return None; }
    if bytes[i] == b'\\' {
        return (i + 2..bytes.len().min(i + 11)).find(|&j| bytes[j] == b'\'').map(|j| j + 1);
    }
    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' { return Some(i + 2); }
    (2..=4).find(|&w| i + w < bytes.len() && bytes[i + w] == b'\'' && (bytes[i] & 0x80) != 0).map(|w| i + w + 1)
}

/// Emit a Profile v2 (`V2Memory`) `Spec.lean` universally quantifying over all
/// valid queries `q : Query` (arbitrary symbolic `q.callerMem`), requiring
/// return scalar `1u64` with `q.callerMem` preserved.
pub fn emit_v2_spec_lean(spec_fn_name: &str) -> String {
    format!(
r#"module
prelude
public import Trusted.MirSemantics

@[expose] public section

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

def expectedReturn (cm : CallerMemory) : TerminalOut :=
  .returned ⟨.scalar ⟨.i64, false, BitVec.ofNat 128 1⟩, cm⟩

noncomputable def {spec_fn_name} (program : Program) : Prop :=
  match Trusted.MirSemantics.getElem? program.bodies 0 with
  | none => False
  | some body =>
    ∀ (q : Query),
      ValidEntryArgsV2 body q →
      let entry := entryProgForBody program 0
      let ret := expectedReturn q.callerMem
      SatisfiesPostV2 entry q (fun outcome => outcome = ret) ∧
        (¬ DivergesV2 entry q) ∧ BehaviorV2 entry q ret

noncomputable def specs : SpecsV2 := ⟨fun _ _ => True, {spec_fn_name}⟩

end Spec

end
"#)
}

/// Emit a Profile v2 (`V2Memory`) `Proof.lean` using `Anneal.MirSymExec.V2`
/// (`symExecTreeV2` + `symExecTreeV2_sound` + `spec_and_behaviorV2_of_exec_eq`)
/// to discharge `UnitTheoremV2` for 0-arg `fn() -> u64` or 1-arg `fn(&[u8]) -> u64`
/// single-body roots universally over arbitrary `q.callerMem`.
pub fn emit_v2_proof_lean(spec_fn_name: &str, fuel: usize) -> String {
    r#"module
prelude
public import Expected
import Anneal.MirSymExec.V2

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.InitLemmas Anneal.MirWp Anneal.MirSymExec.V2

private abbrev u8SliceRefTy : MirTy := .ref .shared (.slice (.int .i8 false))
private abbrev oneU64 : Val := .scalar ⟨.i64, false, BitVec.ofNat 128 1⟩

private theorem and_split {a b : Bool} (h : (a && b) = true) : a = true ∧ b = true := by cases a <;> cases b <;> first | exact ⟨rfl, rfl⟩ | cases h
private theorem or_split {a b : Bool} (h : (a || b) = true) : a = true ∨ b = true := by cases a <;> cases b <;> first | exact Or.inl rfl | exact Or.inr rfl | cases h
private theorem not_eq_false {b : Bool} (h : (!b) = true) : b = false := by cases b <;> first | rfl | cases h
private theorem iw_eq {a b : IntWidth} (h : IntWidth.beq a b = true) : a = b := by cases a <;> cases b <;> first | rfl | cases h
private theorem bool_eq {a b : Bool} (h : (a == b) = true) : a = b := by cases a <;> cases b <;> first | rfl | cases h
private theorem bv128_eq_of_toNat {a b : BitVec 128} (h : a.toNat = b.toNat) : a = b := by
  cases a with | ofFin fa => cases b with | ofFin fb => cases fa with | mk va ha => cases fb with | mk vb hb => dsimp only [BitVec.toNat] at h; subst h; rfl

private def isU64Ty : MirTy → Bool | .int .i64 false => true | _ => false
private theorem isU64Ty_eq {t : MirTy} (h : isU64Ty t = true) : t = .int .i64 false := by
  (cases t <;> try cases h); rename_i w s; cases w <;> cases s <;> first | rfl | cases h

private def isU8SliceRefTy : MirTy → Bool | .ref .shared (.slice (.int .i8 false)) => true | _ => false
private theorem isU8SliceRefTy_eq {t : MirTy} (h : isU8SliceRefTy t = true) : t = u8SliceRefTy := by
  (cases t <;> try cases h); rename_i m pt; (cases m <;> try cases h); (cases pt <;> try cases h)
  rename_i e; (cases e <;> try cases h); rename_i w s; cases w <;> cases s <;> first | rfl | cases h

private def isSliceLen0 : SymValV2 → Bool | .sliceLen (.arg 0) => true | _ => false
private theorem isSliceLen0_eq {sv : SymValV2} (h : isSliceLen0 sv = true) : sv = .sliceLen (.arg 0) := by
  (cases sv <;> try cases h); rename_i i; (cases i <;> try cases h); rename_i k; (cases k <;> try cases h); rfl

private noncomputable def evalClosed : SymValV2 → Option Val :=
  @SymValV2.rec (fun _ => Unit) (fun _ => Option Val) (fun _ => Option (List Val)) () (fun _ _ _ _ _ _ _ => ()) (fun _ => none) (fun v => some v) (fun _ ih => ih.bind valBoolNot?) (fun op _ ih => ih.bind (valUnOp? op)) (fun op _ _ ihL ihR => ihL.bind fun l => ihR.bind fun r => valBinOp? op l r) (fun ty _ ih => ih.bind (valIntCast? ty)) (fun i _ ih => ih.bind (valProjField? i)) (fun n i _ ih => ih.bind (valProjIndex? n i)) (fun e w s _ ih => ih.bind (valIntToBytes? e w s)) (fun e w s _ ih => ih.bind (valIntFromBytes? e w s)) (fun _ ih => ih.map Val.tuple) (fun _ _ ih => ih.map Val.tuple) (fun _ ih => ih.map Val.array) (fun _ _ _ _ _ _ _ => none) (fun _ _ _ _ _ => none) (fun s c _ ih => ih.bind (valPtrToPtr? s c)) (fun _ _ => none) (fun _ _ _ _ _ _ _ _ => none) (fun _ _ _ _ _ _ _ => none) (fun s d _ ih => ih.bind (valDiscriminant? s d)) (some []) (fun _ _ ihH ihT => ihH.bind fun v => ihT.map fun vs => v :: vs)

private noncomputable def evalClosedList : List SymValV2 → Option (List Val) :=
  @SymMemV2.rec_1 (fun _ => Unit) (fun _ => Option Val) (fun _ => Option (List Val)) () (fun _ _ _ _ _ _ _ => ()) (fun _ => none) (fun v => some v) (fun _ ih => ih.bind valBoolNot?) (fun op _ ih => ih.bind (valUnOp? op)) (fun op _ _ ihL ihR => ihL.bind fun l => ihR.bind fun r => valBinOp? op l r) (fun ty _ ih => ih.bind (valIntCast? ty)) (fun i _ ih => ih.bind (valProjField? i)) (fun n i _ ih => ih.bind (valProjIndex? n i)) (fun e w s _ ih => ih.bind (valIntToBytes? e w s)) (fun e w s _ ih => ih.bind (valIntFromBytes? e w s)) (fun _ ih => ih.map Val.tuple) (fun _ _ ih => ih.map Val.tuple) (fun _ ih => ih.map Val.array) (fun _ _ _ _ _ _ _ => none) (fun _ _ _ _ _ => none) (fun s c _ ih => ih.bind (valPtrToPtr? s c)) (fun _ _ => none) (fun _ _ _ _ _ _ _ _ => none) (fun _ _ _ _ _ _ _ => none) (fun s d _ ih => ih.bind (valDiscriminant? s d)) (some []) (fun _ _ ihH ihT => ihH.bind fun v => ihT.map fun vs => v :: vs)

private theorem evalClosed_sound (args : List Val) (base : MemoryState) :
    ∀ sv : SymValV2, ∀ v, evalClosed sv = some v → sv.evalFrom args base = some v :=
  @SymValV2.rec (fun _ => True)
    (fun sv => ∀ v, evalClosed sv = some v → sv.evalFrom args base = some v)
    (fun svs => ∀ vs, evalClosedList svs = some vs → evalSymValsV2From args base svs = some vs)
    trivial (fun _ _ _ _ _ _ _ => trivial) (fun _ _ h => by cases h) (fun _ _ h => by rw [SymValV2.evalFrom_conc]; exact h)
    (fun x ih v h => by cases hx : evalClosed x with | none => change (evalClosed x).bind valBoolNot? = some v at h; rw [hx] at h; cases h | some vx => rw [SymValV2.evalFrom_boolNot, ih vx hx]; change (evalClosed x).bind valBoolNot? = some v at h; rw [hx] at h; exact h)
    (fun op x ih v h => by cases hx : evalClosed x with | none => change (evalClosed x).bind (valUnOp? op) = some v at h; rw [hx] at h; cases h | some vx => rw [SymValV2.evalFrom_unOp, ih vx hx]; change (evalClosed x).bind (valUnOp? op) = some v at h; rw [hx] at h; exact h)
    (fun op l r ihL ihR v h => by
      cases hl : evalClosed l with | none => change ((evalClosed l).bind fun l => (evalClosed r).bind fun r => valBinOp? op l r) = some v at h; rw [hl] at h; cases h | some vl =>
      cases hr : evalClosed r with | none => change ((evalClosed l).bind fun l => (evalClosed r).bind fun r => valBinOp? op l r) = some v at h; rw [hl, hr] at h; cases h | some vr =>
      rw [SymValV2.evalFrom_binOp, ihL vl hl, ihR vr hr]; change ((evalClosed l).bind fun l => (evalClosed r).bind fun r => valBinOp? op l r) = some v at h; rw [hl, hr] at h; exact h)
    (fun ty x ih v h => by cases hx : evalClosed x with | none => change (evalClosed x).bind (valIntCast? ty) = some v at h; rw [hx] at h; cases h | some vx => rw [SymValV2.evalFrom_intCast, ih vx hx]; change (evalClosed x).bind (valIntCast? ty) = some v at h; rw [hx] at h; exact h)
    (fun i x ih v h => by cases hx : evalClosed x with | none => change (evalClosed x).bind (valProjField? i) = some v at h; rw [hx] at h; cases h | some vx => rw [SymValV2.evalFrom_projField, ih vx hx]; change (evalClosed x).bind (valProjField? i) = some v at h; rw [hx] at h; exact h)
    (fun n i x ih v h => by cases hx : evalClosed x with | none => change (evalClosed x).bind (valProjIndex? n i) = some v at h; rw [hx] at h; cases h | some vx => rw [SymValV2.evalFrom_projIndex, ih vx hx]; change (evalClosed x).bind (valProjIndex? n i) = some v at h; rw [hx] at h; exact h)
    (fun e w s x ih v h => by cases hx : evalClosed x with | none => change (evalClosed x).bind (valIntToBytes? e w s) = some v at h; rw [hx] at h; cases h | some vx => rw [SymValV2.evalFrom_intToBytes, ih vx hx]; change (evalClosed x).bind (valIntToBytes? e w s) = some v at h; rw [hx] at h; exact h)
    (fun e w s x ih v h => by cases hx : evalClosed x with | none => change (evalClosed x).bind (valIntFromBytes? e w s) = some v at h; rw [hx] at h; cases h | some vx => rw [SymValV2.evalFrom_intFromBytes, ih vx hx]; change (evalClosed x).bind (valIntFromBytes? e w s) = some v at h; rw [hx] at h; exact h)
    (fun xs ih v h => by cases hxs : evalClosedList xs with | none => change (evalClosedList xs).map Val.tuple = some v at h; rw [hxs] at h; cases h | some vs => rw [SymValV2.evalFrom_tuple, ih vs hxs]; change (evalClosedList xs).map Val.tuple = some v at h; rw [hxs] at h; exact h)
    (fun st xs ih v h => by cases hxs : evalClosedList xs with | none => change (evalClosedList xs).map Val.tuple = some v at h; rw [hxs] at h; cases h | some vs => rw [SymValV2.evalFrom_structVal, ih vs hxs]; change (evalClosedList xs).map Val.tuple = some v at h; rw [hxs] at h; exact h)
    (fun xs ih v h => by cases hxs : evalClosedList xs with | none => change (evalClosedList xs).map Val.array = some v at h; rw [hxs] at h; cases h | some vs => rw [SymValV2.evalFrom_array, ih vs hxs]; change (evalClosedList xs).map Val.array = some v at h; rw [hxs] at h; exact h)
    (fun _ _ _ _ _ _ _ _ h => by cases h) (fun _ _ _ _ _ _ h => by cases h)
    (fun s c x ih v h => by cases hx : evalClosed x with | none => change (evalClosed x).bind (valPtrToPtr? s c) = some v at h; rw [hx] at h; cases h | some vx => rw [SymValV2.evalFrom_ptrToPtr, ih vx hx]; change (evalClosed x).bind (valPtrToPtr? s c) = some v at h; rw [hx] at h; exact h)
    (fun _ _ _ h => by cases h) (fun _ _ _ _ _ _ _ _ _ h => by cases h) (fun _ _ _ _ _ _ _ _ h => by cases h)
    (fun s d x ih v h => by cases hx : evalClosed x with | none => change (evalClosed x).bind (valDiscriminant? s d) = some v at h; rw [hx] at h; cases h | some vx => rw [SymValV2.evalFrom_discriminant, ih vx hx]; change (evalClosed x).bind (valDiscriminant? s d) = some v at h; rw [hx] at h; exact h)
    (fun _ h => by cases h; rfl)
    (fun x xs ihH ihT vs h => by
      change ((evalClosed x).bind fun v => (evalClosedList xs).map fun vs => v :: vs) = some vs at h
      cases hx : evalClosed x with | none => rw [hx] at h; cases h | some vx =>
      cases hxs : evalClosedList xs with | none => rw [hx, hxs] at h; cases h | some vxs =>
      rw [hx, hxs] at h; dsimp only [Option.bind, Option.map] at h; cases h
      change (match x.evalFrom args base with | none => none | some v => match evalSymValsV2From args base xs with | none => none | some vs => some (v :: vs)) = _
      rw [ihH vx hx, ihT vxs hxs])

private def isCmpOp : BinOp → Bool | .eq | .ne | .lt | .le | .gt | .ge => true | _ => false
private noncomputable def isClosedUsize (sv : SymValV2) : Bool :=
  match evalClosed sv with | some (.scalar s) => IntWidth.beq s.width .isize && !s.signed | _ => false
private noncomputable def isSliceLenCmp : SymValV2 → Bool
  | .binOp op l r => isCmpOp op && ((isSliceLen0 l && isClosedUsize r) || (isClosedUsize l && isSliceLen0 r))
  | _ => false

private def isEntryMem : SymMemV2 → Bool | .entry => true | _ => false
private def isArg0 : SymValV2 → Bool | .arg 0 => true | _ => false
private def isSharedU8Slice (m : Mutability) (pt : MirTy) : Bool := match m, pt with | .shared, .slice (.int .i8 false) => true | _, _ => false
private theorem isEntryMem_eq {m : SymMemV2} (h : isEntryMem m = true) : m = .entry := by cases m <;> first | rfl | cases h
private theorem isArg0_eq {sv : SymValV2} (h : isArg0 sv = true) : sv = .arg 0 := by (cases sv <;> try cases h); rename_i k; cases k <;> first | rfl | cases h
private theorem isSharedU8Slice_eq {m : Mutability} {pt : MirTy} (h : isSharedU8Slice m pt = true) : m = .shared ∧ pt = .slice (.int .i8 false) := by
  (cases m <;> try cases h); (cases pt <;> try cases h); rename_i e; (cases e <;> try cases h); rename_i w s; cases w <;> cases s <;> first | exact ⟨rfl, rfl⟩ | cases h

private def isUsizeTy : MirTy → Bool | .int .isize false => true | _ => false
private def isBoolTy : MirTy → Bool | .bool => true | _ => false
private theorem isUsizeTy_eq {t : MirTy} (h : isUsizeTy t = true) : t = .int .isize false := by (cases t <;> try cases h); rename_i w s; cases w <;> cases s <;> first | rfl | cases h
private theorem isBoolTy_eq {t : MirTy} (h : isBoolTy t = true) : t = .bool := by cases t <;> first | rfl | cases h

private noncomputable def checkOneObs (hasSlice : Bool) : SymObligationV2 → Bool
  | .checkVal sv ty => match evalClosed sv with
    | some v => checkValV2 v ty
    | none => hasSlice && ((isArg0 sv && isU8SliceRefTy ty) || ((isSliceLen0 sv && isUsizeTy ty) || (isSliceLenCmp sv && isBoolTy ty)))
  | .reborrowValid m reqMut pt sv => hasSlice && isEntryMem m && isSharedU8Slice reqMut pt && isArg0 sv
  | .refsValid sv ty m => hasSlice && isArg0 sv && isU8SliceRefTy ty && isEntryMem m
  | _ => false

private noncomputable def checkObs (hasSlice : Bool) : List SymObligationV2 → Bool
  | [] => true
  | o :: rest => checkOneObs hasSlice o && checkObs hasSlice rest

private noncomputable def checkTree (hasSlice : Bool) : SymTreeV2 → Bool :=
  @SymTreeV2.rec (fun _ => Bool) (fun _ => IntWidth → BitVec 128 → Bool) (fun retTy val obs mem => isU64Ty retTy && (match mem with | .entry => true | _ => false) && checkObs hasSlice obs && match evalClosed val with | some (.scalar s) => IntWidth.beq s.width .i64 && !s.signed && Nat.beq s.bits.toNat 1 | _ => false) (fun cond obs _ _ ihF ihT => checkObs hasSlice obs && match evalClosed cond with | some (.bool true) => ihT | some (.bool false) => ihF | _ => hasSlice && isSliceLenCmp cond && ihF && ihT) (fun w s discr obs _ ihB => checkObs hasSlice obs && match evalClosed discr with | some (.scalar sv) => IntWidth.beq sv.width w && (sv.signed == s) && sv.wf && ihB w sv.bits | _ => false) (fun cond exp obs _ ihN => checkObs hasSlice obs && match evalClosed cond with | some (.bool b) => (b == exp) && ihN | _ => false) (fun _ _ _ => false) (fun _ _ _ _ _ _ => false) (fun _ ihO _ _ => ihO) (fun cBits _ _ ihT ihR w dBits => if truncateBits w dBits == truncateBits w cBits then ihT else ihR w dBits)

private noncomputable def checkBranches (hasSlice : Bool) : SymSwitchBranchesV2 → IntWidth → BitVec 128 → Bool :=
  @SymSwitchBranchesV2.rec (fun _ => Bool) (fun _ => IntWidth → BitVec 128 → Bool) (fun retTy val obs mem => isU64Ty retTy && (match mem with | .entry => true | _ => false) && checkObs hasSlice obs && match evalClosed val with | some (.scalar s) => IntWidth.beq s.width .i64 && !s.signed && Nat.beq s.bits.toNat 1 | _ => false) (fun cond obs _ _ ihF ihT => checkObs hasSlice obs && match evalClosed cond with | some (.bool true) => ihT | some (.bool false) => ihF | _ => hasSlice && isSliceLenCmp cond && ihF && ihT) (fun w s discr obs _ ihB => checkObs hasSlice obs && match evalClosed discr with | some (.scalar sv) => IntWidth.beq sv.width w && (sv.signed == s) && sv.wf && ihB w sv.bits | _ => false) (fun cond exp obs _ ihN => checkObs hasSlice obs && match evalClosed cond with | some (.bool b) => (b == exp) && ihN | _ => false) (fun _ _ _ => false) (fun _ _ _ _ _ _ => false) (fun _ ihO _ _ => ihO) (fun cBits _ _ ihT ihR w dBits => if truncateBits w dBits == truncateBits w cBits then ihT else ihR w dBits)

private abbrev SliceArg0Ok (q : Query) : Prop :=
  ∃ p len, q.args = [.slicePtr p len] ∧ refValidInMem (entryMemoryWithCaller q.callerMem) .shared (.slice (.int .i8 false)) (.slicePtr p len) = .ok () ∧ checkValV2 (.slicePtr p len) u8SliceRefTy = true

private theorem sliceLenCmp_eval {q : Query} {cond : SymValV2} (hS : SliceArg0Ok q) (hCmp : isSliceLenCmp cond = true) :
    ∃ b : Bool, cond.evalFrom q.args (entryMemoryWithCaller q.callerMem) = some (.bool b) := by
  let ⟨p, len, hArgs, _, _⟩ := hS
  have hLenEv : (SymValV2.sliceLen (.arg 0)).evalFrom q.args (entryMemoryWithCaller q.callerMem) =
      some (.scalar ⟨.isize, false, truncateBits .isize (BitVec.ofNat 128 len.toNat)⟩) := by rw [SymValV2.evalFrom_sliceLen, SymValV2.evalFrom_arg, hArgs]; rfl
  have hBin : ∀ (op : BinOp) (s1 s2 : ScalarVal), s1.width = .isize → s2.width = .isize → s1.signed = false → s2.signed = false →
      isCmpOp op = true → ∃ b : Bool, valBinOp? op (.scalar s1) (.scalar s2) = some (.bool b) := by
    intro op s1 s2 hw1 hw2 hs1 hs2 hop; cases s1; cases s2; simp only at hw1 hw2 hs1 hs2; subst hw1 hw2 hs1 hs2
    cases op <;> simp only [isCmpOp] at hop <;> try cases hop; all_goals exact ⟨_, rfl⟩
  (cases cond <;> try cases hCmp); rename_i op l r
  unfold isSliceLenCmp at hCmp; have ⟨hOp, hOr⟩ := and_split hCmp
  cases or_split hOr with
  | inl hLR =>
    have ⟨hL, hR⟩ := and_split hLR; have hLEq := isSliceLen0_eq hL; subst hLEq; unfold isClosedUsize at hR
    cases hr : evalClosed r with | none => rw [hr] at hR; cases hR | some vr =>
    (cases vr <;> (rw [hr] at hR; try cases hR)); rename_i sr; have ⟨hWR, hSR⟩ := and_split hR
    rw [SymValV2.evalFrom_binOp, hLenEv, evalClosed_sound _ _ r _ hr]; exact hBin op _ sr rfl (iw_eq hWR) rfl (not_eq_false hSR) hOp
  | inr hRL =>
    have ⟨hL, hR⟩ := and_split hRL; have hREq := isSliceLen0_eq hR; subst hREq; unfold isClosedUsize at hL
    cases hl : evalClosed l with | none => rw [hl] at hL; cases hL | some vl =>
    (cases vl <;> (rw [hl] at hL; try cases hL)); rename_i sl; have ⟨hWL, hSL⟩ := and_split hL
    rw [SymValV2.evalFrom_binOp, evalClosed_sound _ _ l _ hl, hLenEv]; exact hBin op sl _ (iw_eq hWL) rfl (not_eq_false hSL) rfl hOp

private theorem checkOneObs_sound {hasSlice : Bool} {q : Query} (hSlice : hasSlice = true → SliceArg0Ok q) :
    ∀ o, checkOneObs hasSlice o = true → symObligationHoldsV2From q.args (entryMemoryWithCaller q.callerMem) o
  | .checkVal sv ty, h => by
    change (match evalClosed sv with | some v => checkValV2 v ty | none => hasSlice && ((isArg0 sv && isU8SliceRefTy ty) || ((isSliceLen0 sv && isUsizeTy ty) || (isSliceLenCmp sv && isBoolTy ty)))) = true at h
    cases hv : evalClosed sv with
    | some v => rw [hv] at h; exact ⟨v, evalClosed_sound _ _ sv v hv, h⟩
    | none =>
      rw [hv] at h; have ⟨hS, hOr0⟩ := and_split h
      cases or_split hOr0 with
      | inl hArg =>
        have ⟨hA, hTy⟩ := and_split hArg; have hAE := isArg0_eq hA; have hTyE := isU8SliceRefTy_eq hTy; subst hAE hTyE
        let ⟨p, len, hArgs, _, hChkV⟩ := hSlice hS; exact ⟨.slicePtr p len, by rw [SymValV2.evalFrom_arg, hArgs]; rfl, hChkV⟩
      | inr hOr =>
        cases or_split hOr with
        | inl hLen =>
          have ⟨hSv, hTy⟩ := and_split hLen; have hSvE := isSliceLen0_eq hSv; have hTyE := isUsizeTy_eq hTy; subst hSvE hTyE
          let ⟨p, len, hArgs, _, _⟩ := hSlice hS
          exact ⟨.scalar ⟨.isize, false, truncateBits .isize (BitVec.ofNat 128 len.toNat)⟩, by rw [SymValV2.evalFrom_sliceLen, SymValV2.evalFrom_arg, hArgs]; rfl, checkVal_scalar_truncateBits .isize false _⟩
        | inr hCmp =>
          have ⟨hC, hTy⟩ := and_split hCmp; have hTyE := isBoolTy_eq hTy; subst hTyE
          let ⟨b, hEv⟩ := sliceLenCmp_eval (hSlice hS) hC; exact ⟨.bool b, hEv, rfl⟩
  | .reborrowValid m reqMut pt sv, h => by
    have ⟨h1, hA⟩ := and_split h; have ⟨h2, hSP⟩ := and_split h1; have ⟨hS, hM⟩ := and_split h2
    have hMEq := isEntryMem_eq hM; have ⟨hMutEq, hPtEq⟩ := isSharedU8Slice_eq hSP; have hAEq := isArg0_eq hA
    subst hMEq hMutEq hPtEq hAEq; let ⟨p, len, hArgs, hRef, _⟩ := hSlice hS
    exact ⟨entryMemoryWithCaller q.callerMem, .slicePtr p len, rfl, by rw [SymValV2.evalFrom_arg, hArgs]; rfl, hRef⟩
  | .refsValid sv ty m, h => by
    have ⟨h1, hM⟩ := and_split h; have ⟨h2, hTy⟩ := and_split h1; have ⟨hS, hA⟩ := and_split h2
    have hMEq := isEntryMem_eq hM; have hTyEq := isU8SliceRefTy_eq hTy; have hAEq := isArg0_eq hA
    subst hMEq hTyEq hAEq; let ⟨p, len, hArgs, hRef, _⟩ := hSlice hS
    refine ⟨entryMemoryWithCaller q.callerMem, .slicePtr p len, rfl, by rw [SymValV2.evalFrom_arg, hArgs]; rfl, ?_⟩; unfold refsValidInMem; rw [hRef]
  | .readable _ _ _, h | .writable _ _ _ _, h | .ptrAddInBounds _ _ _ _, h
  | .sliceConstElemValid _ _ _ _ _ _, h | .sliceDynElemValid _ _ _ _, h | .nonOverlapping _ _ _ _ _, h => by cases h

private theorem checkObs_sound {hasSlice : Bool} {q : Query} (hSlice : hasSlice = true → SliceArg0Ok q) :
    ∀ obs, checkObs hasSlice obs = true → symObligationsHoldV2 q.args q.callerMem obs
  | [], _ => trivial
  | o :: rest, h => by unfold checkObs at h; have ⟨hO, hR⟩ := and_split h; exact ⟨checkOneObs_sound hSlice o hO, checkObs_sound hSlice rest hR⟩

private theorem checkTree_sound {p : Program} {q : Query} {hasSlice : Bool}
    (hCM : validCallerMemory q.callerMem = true) (hSlice : hasSlice = true → SliceArg0Ok q) :
    ∀ tree, checkTree hasSlice tree = true →
      SymTreeHoldsV2 p q (fun o => o = Spec.expectedReturn q.callerMem) (fun _ _ _ => False) (fun _ _ _ _ _ _ => False) tree :=
  @SymTreeV2.rec
    (fun tree => checkTree hasSlice tree = true → SymTreeHoldsV2 p q (fun o => o = Spec.expectedReturn q.callerMem) (fun _ _ _ => False) (fun _ _ _ _ _ _ => False) tree)
    (fun branches => ∀ w dBits, checkBranches hasSlice branches w dBits = true → symSwitchBranchesHoldV2 p q (fun o => o = Spec.expectedReturn q.callerMem) (fun _ _ _ => False) (fun _ _ _ _ _ _ => False) branches w dBits)
    (fun retTy val obs mem h => by
      unfold checkTree at h; have ⟨h1, hVal⟩ := and_split h; have ⟨h2, hObs⟩ := and_split h1; have ⟨hTy, hMem⟩ := and_split h2
      have hTyEq := isU64Ty_eq hTy; subst hTyEq; (cases mem <;> try cases hMem)
      cases hv : evalClosed val with | none => rw [hv] at hVal; cases hVal | some v =>
      (cases v <;> (rw [hv] at hVal; try cases hVal)); rename_i s
      have ⟨h3, hBits⟩ := and_split hVal; have ⟨hW, hS⟩ := and_split h3
      have hWEq := iw_eq hW; have hSEq := not_eq_false hS; have hBEq : s.bits = BitVec.ofNat 128 1 := bv128_eq_of_toNat (Nat.eq_of_beq_eq_true hBits)
      have hSc : Val.scalar s = oneU64 := by cases s; simp only at hWEq hSEq hBEq; subst hWEq hSEq hBEq; rfl
      have hEv := evalClosed_sound q.args (entryMemoryWithCaller q.callerMem) val (.scalar s) hv; rw [hSc] at hEv
      exact SymTreeHoldsV2.ret_entry (checkObs_sound hSlice obs hObs) hCM hEv rfl rfl rfl)
    (fun cond obs _ _ ihF ihT h => by
      unfold checkTree at h; have ⟨hObs, hC⟩ := and_split h; refine ⟨checkObs_sound hSlice obs hObs, ?_⟩
      cases hc : evalClosed cond with
      | some v => cases v with
        | bool b => rw [hc] at hC; cases b with
          | true => exact ⟨true, evalClosed_sound _ _ cond _ hc, fun hf => False.elim (Bool.noConfusion hf), fun _ => ihT hC⟩
          | false => exact ⟨false, evalClosed_sound _ _ cond _ hc, fun _ => ihF hC, fun ht => False.elim (Bool.noConfusion ht)⟩
        | _ => rw [hc] at hC; have ⟨h1, hT⟩ := and_split hC; have ⟨h2, hF⟩ := and_split h1; have ⟨hS, hCmp⟩ := and_split h2; let ⟨b, hEv⟩ := sliceLenCmp_eval (hSlice hS) hCmp; exact ⟨b, hEv, fun _ => ihF hF, fun _ => ihT hT⟩
      | none => rw [hc] at hC; have ⟨h1, hT⟩ := and_split hC; have ⟨h2, hF⟩ := and_split h1; have ⟨hS, hCmp⟩ := and_split h2; let ⟨b, hEv⟩ := sliceLenCmp_eval (hSlice hS) hCmp; exact ⟨b, hEv, fun _ => ihF hF, fun _ => ihT hT⟩)
    (fun w s discr obs _ ihB h => by
      unfold checkTree at h; have ⟨hObs, hD⟩ := and_split h; refine ⟨checkObs_sound hSlice obs hObs, ?_⟩
      cases hd : evalClosed discr with | none => rw [hd] at hD; cases hD | some v =>
      (cases v <;> (rw [hd] at hD; try cases hD)); rename_i sv
      have ⟨h1, hBr⟩ := and_split hD; have ⟨h2, hWf⟩ := and_split h1; have ⟨hW, hS⟩ := and_split h2
      exact ⟨sv, evalClosed_sound _ _ discr _ hd, iw_eq hW, bool_eq hS, hWf, ihB w sv.bits hBr⟩)
    (fun cond exp obs _ ihN h => by
      unfold checkTree at h; have ⟨hObs, hC⟩ := and_split h; refine ⟨checkObs_sound hSlice obs hObs, ?_⟩
      cases hc : evalClosed cond with | none => rw [hc] at hC; cases hC | some v =>
      (cases v <;> (rw [hc] at hC; try cases hC)); rename_i b
      have ⟨hEq, hNext⟩ := and_split hC; have hBEq := bool_eq hEq; subst hBEq; exact ⟨evalClosed_sound _ _ cond _ hc, ihN hNext⟩)
    (fun _ _ _ h => by cases h) (fun _ _ _ _ _ _ h => by cases h) (fun _ ihO _ _ h => ihO h)
    (fun cBits t r ihT ihR w dBits h => by
      change (if truncateBits w dBits == truncateBits w cBits then checkTree hasSlice t else checkBranches hasSlice r w dBits) = true at h
      change (if truncateBits w dBits == truncateBits w cBits then _ else _)
      cases hEq : (truncateBits w dBits == truncateBits w cBits) with | true => rw [hEq] at h; exact ihT h | false => rw [hEq] at h; exact ihR w dBits h)

private noncomputable def runAndCheck (body : Body) : Bool :=
  match symExecTreeV2 body SymCutConfigV2.empty __FUEL__ (initSymFrameV2 0 body) [] with
  | .error _ => false
  | .ok tree =>
    if Nat.beq body.argumentCount 0 then checkTree false tree
    else if Nat.beq body.argumentCount 1 && isU8SliceRefTy ((body.locals.drop 1).headD .unit) then checkTree true tree
    else false

theorem sym_checked : runAndCheck Captured.body_0 = true := rfl

private theorem core_ok (q : Query) (hValid : ValidEntryArgsV2 Captured.body_0 q) :
    WellFormedV2 (entryProgForBody Captured.program 0) q ∧
    SatisfiesPostV2 (entryProgForBody Captured.program 0) q (fun o => o = Spec.expectedReturn q.callerMem) ∧
    (¬ DivergesV2 (entryProgForBody Captured.program 0) q) ∧
    BehaviorV2 (entryProgForBody Captured.program 0) q (Spec.expectedReturn q.callerMem) := by
  have hChk := sym_checked; unfold runAndCheck at hChk
  cases hExec : symExecTreeV2 Captured.body_0 SymCutConfigV2.empty __FUEL__ (initSymFrameV2 0 Captured.body_0) [] with
  | error _ => rw [hExec] at hChk; cases hChk
  | ok tree =>
    rw [hExec] at hChk; dsimp only at hChk
    let ctx : BodyCtx := ⟨Captured.program, 0, Captured.body_0⟩
    have hInit := ctx.initStateV2_ok_frameV2 rfl rfl hValid rfl
    have hWf := initSymFrameV2_locals_wf 0 Captured.body_0
    have hRun : ∀ hasSlice, (hasSlice = true → SliceArg0Ok q) →
        (∀ k, k < Captured.body_0.argumentCount → ∃ v, Trusted.MirSemantics.getElem? q.args k = some v) →
        checkTree hasSlice tree = true →
        WellFormedV2 (entryProgForBody Captured.program 0) q ∧
        SatisfiesPostV2 (entryProgForBody Captured.program 0) q (fun o => o = Spec.expectedReturn q.callerMem) ∧
        (¬ DivergesV2 (entryProgForBody Captured.program 0) q) ∧
        BehaviorV2 (entryProgForBody Captured.program 0) q (Spec.expectedReturn q.callerMem) := by
      intro hasSlice hSl hArgLen hT
      have hConc := initSymFrameV2_concretize (defId := 0) (cm := q.callerMem) hArgLen
      have hHolds := checkTree_sound (p := entryProgForBody Captured.program 0) hValid.1 hSl tree hT
      have hRuns := symExecTreeV2_sound hValid.1 (fun _ _ _ h => False.elim h) (fun _ _ _ _ _ _ h => False.elim h)
        (show Trusted.MirSemantics.getElem? (entryProgForBody Captured.program 0).bodies 0 = some Captured.body_0 from rfl) rfl hWf hConc hExec hHolds
      let ⟨_, hEP⟩ := execProgV2_of_runsV2 hInit hRuns
      let ⟨hWfR, hBeh, hNoDiv, hPost⟩ := spec_and_behaviorV2_of_exec_eq hEP
      exact ⟨hWfR, hPost _ rfl, hNoDiv, hBeh⟩
    cases h0 : Nat.beq Captured.body_0.argumentCount 0 with
    | true => rw [ite_bool_true h0] at hChk; exact hRun false (fun h => by cases h) (fun k hk => by rw [Nat.eq_of_beq_eq_true h0] at hk; exact False.elim (Nat.not_lt_zero k hk)) hChk
    | false =>
      rw [ite_bool_false h0] at hChk
      cases h1 : (Nat.beq Captured.body_0.argumentCount 1 && isU8SliceRefTy ((Captured.body_0.locals.drop 1).headD .unit)) with
      | false => rw [ite_bool_false h1] at hChk; cases hChk
      | true =>
        rw [ite_bool_true h1] at hChk
        have ⟨hCnt1B, hTyB⟩ := and_split h1; have hCnt1 := Nat.eq_of_beq_eq_true hCnt1B; have hTy := isU8SliceRefTy_eq hTyB
        have hParams : (Captured.body_0.locals.drop 1).take Captured.body_0.argumentCount = [u8SliceRefTy] := by
          rw [hCnt1]; cases hD : Captured.body_0.locals.drop 1 with | nil => rw [hD] at hTy; cases hTy | cons t _ => rw [hD] at hTy; change t = u8SliceRefTy at hTy; rw [hTy]; rfl
        have hMatch : checkArgsMatchV2 q.args [u8SliceRefTy] = true := by have h := hValid.2.1; rw [hParams] at h; exact h
        let ⟨v, hArgs, hCheckV⟩ := checkArgsMatchV2_singleton_inv hMatch
        have hRV : refsValidInMem (entryMemoryWithCaller q.callerMem) u8SliceRefTy v = true := by
          have h := hValid.2.2.1; rw [hParams, hArgs] at h; change (refsValidInMem (entryMemoryWithCaller q.callerMem) u8SliceRefTy v && true) = true at h; exact (and_split h).1
        have hSl : SliceArg0Ok q := by
          cases checkValV2_ref_iff.mp hCheckV with
          | inl hBad => cases hBad.1
          | inr hRest => cases hRest with
            | inl hOk =>
              let ⟨_, p, len, hEqV, _⟩ := hOk; subst hEqV; refine ⟨p, len, hArgs, ?_, hCheckV⟩; unfold refsValidInMem at hRV
              cases hR : refValidInMem (entryMemoryWithCaller q.callerMem) .shared (.slice (.int .i8 false)) (.slicePtr p len) with
              | ok u => cases u; rfl | error _ => rw [hR] at hRV; cases hRV
            | inr hBad => let ⟨⟨_, hBad'⟩, _⟩ := hBad; cases hBad'
        exact hRun true (fun _ => hSl) (fun k hk => by rw [hCnt1] at hk; cases k with | zero => rw [hArgs]; exact ⟨v, rfl⟩ | succ k' => exact False.elim (Nat.not_lt_zero k' (Nat.lt_of_succ_lt_succ hk))) hChk

theorem totalCorrectness : Spec.__SPEC_FN__ Captured.program := fun q hValid => (core_ok q hValid).2

public theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, totalCorrectness⟩
  intro id body found
  cases id with
  | zero => have same : Captured.body_0 = body := Option.some.inj found; subst body; refine ⟨found, rfl, fun q hValid _ => (core_ok q hValid).1⟩
  | succ _ => cases found

end Proof
"#
    .replace("__SPEC_FN__", spec_fn_name)
    .replace("__FUEL__", &fuel.to_string())
}

/// Fail-closed Rust source preflight for Profile v2 (`V2Memory`).
pub fn preflight_v2_rust(src: &str) -> Result<(), String> {
    if !src.contains("#![no_std]") { return Err("Profile v2 rust_source must declare #![no_std]".to_string()); }
    if !src.contains("#![forbid(unsafe_code)]") { return Err("Profile v2 rust_source must declare #![forbid(unsafe_code)]".to_string()); }
    if contains_float_type(src) { return Err("Profile v2 rust_source must be float-free (found f32/f64)".to_string()); }
    for banned in ["panic!(", ".unwrap(", ".expect(", "todo!(", "unimplemented!(", "unreachable!("] {
        if src.contains(banned) { return Err(format!("Profile v2 rust_source must be panic-free (found {banned})")); }
    }
    if has_rust_word(&src.replace("unsafe_code", ""), "unsafe") { return Err("Profile v2 rust_source must be unsafe-free".to_string()); }
    if src.contains("*const") || src.contains("*mut") { return Err("Profile v2 rust_source must be raw-pointer-free (*const/*mut)".to_string()); }
    Ok(())
}

/// Fail-closed Lean preflight checks specific to Profile v2 (`V2Memory`).
pub fn preflight_v2_lean(spec_lean: &str, _proof_lean: &str, errors: &mut Vec<String>) {
    if !has_lean_word(spec_lean, "SpecsV2") {
        errors.push("Profile v2 Spec.lean must declare SpecsV2".to_string());
    }
}

/// Profile-aware Receipt Schema v3 auditor (`V2Memory` requires explicit Profile v2
/// disclosure in `assumptions`, e.g. `"experimental Profile v2 MIR semantics"`).
pub fn audit_receipt_v3_for_profile(json: &str, profile: AnnealProfile) -> ReceiptAudit {
    let mut audit = parse_and_audit_receipt_v3(json);
    if profile == AnnealProfile::V2Memory {
        if let Ok(receipt) = serde_json::from_str::<ReceiptV3>(json) {
            if !receipt.assumptions.iter().any(|a| a.to_ascii_lowercase().contains("profile v2")) {
                audit.errors.push("Profile v2 receipt must explicitly disclose Profile v2 in assumptions".to_string());
                audit.valid = false;
            }
        }
    }
    audit
}

fn contains_float_type(src: &str) -> bool {
    let bytes = src.as_bytes();
    ["f32", "f64"].iter().any(|needle| {
        let mut pos = 0usize;
        while let Some(rel) = src[pos..].find(needle) {
            let (idx, end) = (pos + rel, pos + rel + needle.len());
            let prev = idx > 0 && bytes[idx - 1].is_ascii_alphabetic();
            let next = end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            if !prev && !next { return true; }
            pos = idx + 1;
        }
        false
    })
}
fn has_rust_word(src: &str, w: &str) -> bool {
    src.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').any(|x| x == w)
}
fn has_lean_word(src: &str, w: &str) -> bool {
    src.lines().any(|l| has_rust_word(l.split("--").next().unwrap_or(""), w))
}
