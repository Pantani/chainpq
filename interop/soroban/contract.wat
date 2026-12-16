;; Minimal Soroban contract over the CAP-0087 host functions.
;;
;; Arguments and results are Soroban values in their 64-bit form. They go to the
;; host unchanged, so every length check is the host's own.
(module
  (type $verify (func (param i64 i64 i64 i64) (result i64)))
  (import "c" "A" (func $verify_sig_ml_dsa_44 (type $verify)))
  (import "c" "B" (func $verify_sig_ml_dsa_65 (type $verify)))
  (import "c" "C" (func $verify_sig_ml_dsa_87 (type $verify)))

  (func (export "verify_44") (type $verify)
    (call $verify_sig_ml_dsa_44 (local.get 0) (local.get 1) (local.get 2) (local.get 3)))
  (func (export "verify_65") (type $verify)
    (call $verify_sig_ml_dsa_65 (local.get 0) (local.get 1) (local.get 2) (local.get 3)))
  (func (export "verify_87") (type $verify)
    (call $verify_sig_ml_dsa_87 (local.get 0) (local.get 1) (local.get 2) (local.get 3)))

  ;; XDR ScEnvMetaEntry: interface version, protocol 30, pre-release 0.
  (@custom "contractenvmetav0" "\00\00\00\00\00\00\00\1e\00\00\00\00"))
