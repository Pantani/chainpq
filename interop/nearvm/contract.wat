;; Minimal NEAR contract over the ml_dsa_verify host function.
;;
;; Input: signature length (u32 LE) | public key length (u32 LE) | signature |
;; public key | message. The lengths go to the host unchecked, so every length
;; check is the host's own. Input must fit in one 64 KiB page.
(module
  (import "env" "input" (func $input (param i64)))
  (import "env" "register_len" (func $register_len (param i64) (result i64)))
  (import "env" "read_register" (func $read_register (param i64 i64)))
  (import "env" "value_return" (func $value_return (param i64 i64)))
  (import "env" "ml_dsa_verify"
    (func $ml_dsa_verify (param i64 i64 i64 i64 i64 i64) (result i64)))
  (memory (export "memory") 1)

  (func (export "verify")
    (local $len i64) (local $sig_len i64) (local $pk_len i64) (local $pk i64) (local $msg i64)
    (call $input (i64.const 0))
    (local.set $len (call $register_len (i64.const 0)))
    (call $read_register (i64.const 0) (i64.const 0))
    (local.set $sig_len (i64.load32_u (i32.const 0)))
    (local.set $pk_len (i64.load32_u (i32.const 4)))
    (local.set $pk (i64.add (i64.const 8) (local.get $sig_len)))
    (local.set $msg (i64.add (local.get $pk) (local.get $pk_len)))
    ;; The result overwrites the input, which the host has read by then.
    (i64.store (i32.const 0)
      (call $ml_dsa_verify
        (local.get $sig_len) (i64.const 8)
        (i64.sub (local.get $len) (local.get $msg)) (local.get $msg)
        (local.get $pk_len) (local.get $pk)))
    (call $value_return (i64.const 8) (i64.const 0))))
