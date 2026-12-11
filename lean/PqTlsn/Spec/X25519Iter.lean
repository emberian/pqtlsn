import PqTlsn.Spec.X25519

/-! # The RFC 7748 section 5.2 iteration test, 1000 iterations, checked in the kernel

`k, u := X25519(k, u), k` from `k = u = 9`, a thousand times. Ten chunks of 100 iterations, each checked by
`decide +kernel` from the state the previous one ends in (about 16 s and 3 GB each), composed by `iterX_add`.
Not imported by `PqTlsn.lean`: check it with `lake build PqTlsn.Spec.X25519Iter`. -/

namespace PqTlsn.Spec.X25519

set_option autoImplicit false

/-- The iteration of RFC 7748 section 5.2. -/
def iterX : Nat → List Nat × List Nat → List Nat × List Nat
  | 0, ku => ku
  | n + 1, (k, u) => iterX n (x25519 k u, k)

theorem iterX_add (a b : Nat) (x : List Nat × List Nat) : iterX (a + b) x = iterX b (iterX a x) := by
  induction a generalizing x with
  | zero => rw [Nat.zero_add]; rfl
  | succ a ih =>
    obtain ⟨k, u⟩ := x
    rw [Nat.succ_add]
    exact ih (x25519 k u, k)

set_option maxRecDepth 100000 in
theorem iter_chunk0 :
    iterX 100 (basePoint, basePoint) =
      (unhex "b1a5a73158904c020866c13939dd7e1aa26852ee1d2609c92e5a8f1debe2150a", unhex "4f5d42724afd7c6e46259e753d3f9e186b72c47f692881c0d069c481ddaf3362") := by
  decide +kernel

set_option maxRecDepth 100000 in
theorem iter_chunk1 :
    iterX 100 (unhex "b1a5a73158904c020866c13939dd7e1aa26852ee1d2609c92e5a8f1debe2150a", unhex "4f5d42724afd7c6e46259e753d3f9e186b72c47f692881c0d069c481ddaf3362") =
      (unhex "984fa14d4393c8d885ac7732f278c7761fb5355e742f3bbc0b6f4d454527941e", unhex "a376bd8f41c632d273ba4e9ac09d6e855d2683179d31fe3880a572ee458cdd18") := by
  decide +kernel

set_option maxRecDepth 100000 in
theorem iter_chunk2 :
    iterX 100 (unhex "984fa14d4393c8d885ac7732f278c7761fb5355e742f3bbc0b6f4d454527941e", unhex "a376bd8f41c632d273ba4e9ac09d6e855d2683179d31fe3880a572ee458cdd18") =
      (unhex "ab01f96be0469f1978174ca1519d0328c40930be793551548917dd2e624ce612", unhex "9293f84b227cdea26c7afa989a225a9aa785457dc46d99f533a07f51d064b545") := by
  decide +kernel

set_option maxRecDepth 100000 in
theorem iter_chunk3 :
    iterX 100 (unhex "ab01f96be0469f1978174ca1519d0328c40930be793551548917dd2e624ce612", unhex "9293f84b227cdea26c7afa989a225a9aa785457dc46d99f533a07f51d064b545") =
      (unhex "2399608008c44ac6582baaf9a88911474d95975c11a83e6241bb6a83e41f8542", unhex "6ae5229f3a56fcf5533e2381f913f3af48c8b083d7d1f8f65970f3ea772b8510") := by
  decide +kernel

set_option maxRecDepth 100000 in
theorem iter_chunk4 :
    iterX 100 (unhex "2399608008c44ac6582baaf9a88911474d95975c11a83e6241bb6a83e41f8542", unhex "6ae5229f3a56fcf5533e2381f913f3af48c8b083d7d1f8f65970f3ea772b8510") =
      (unhex "ee02e4dc8b2e74d8d3f639ff1dd40333160acdeaa30c0ea294c8bc42af097956", unhex "d9213fd1a4768a016038936bae5e7ef970ae9be0ed7a84416ab9e86d39b04e21") := by
  decide +kernel

set_option maxRecDepth 100000 in
theorem iter_chunk5 :
    iterX 100 (unhex "ee02e4dc8b2e74d8d3f639ff1dd40333160acdeaa30c0ea294c8bc42af097956", unhex "d9213fd1a4768a016038936bae5e7ef970ae9be0ed7a84416ab9e86d39b04e21") =
      (unhex "bab750beb8c87eb5f03199f934d9ee217c157cb1ec9f63941b9609f51d39262f", unhex "4a6cd4779fad25bb51aaa8e99dd3f7ef37573bbf24167c22140314a9bc61f960") := by
  decide +kernel

set_option maxRecDepth 100000 in
theorem iter_chunk6 :
    iterX 100 (unhex "bab750beb8c87eb5f03199f934d9ee217c157cb1ec9f63941b9609f51d39262f", unhex "4a6cd4779fad25bb51aaa8e99dd3f7ef37573bbf24167c22140314a9bc61f960") =
      (unhex "fd8cbe6e7e4af8d2946765526b266214c45c722f5b67694678eb6f1a004a4904", unhex "bd323b9285caa2eee8d8984014c6878237bb31099113c929f6373828f6f5054c") := by
  decide +kernel

set_option maxRecDepth 100000 in
theorem iter_chunk7 :
    iterX 100 (unhex "fd8cbe6e7e4af8d2946765526b266214c45c722f5b67694678eb6f1a004a4904", unhex "bd323b9285caa2eee8d8984014c6878237bb31099113c929f6373828f6f5054c") =
      (unhex "2de9b4d2664411c7d60cf96d37e76279e161c89d109d99cd36dc420fce2a7b2b", unhex "74b9ad0db39cd92c2d15eb13d92ca3457a56e2f4165e342b151ba07fd678557a") := by
  decide +kernel

set_option maxRecDepth 100000 in
theorem iter_chunk8 :
    iterX 100 (unhex "2de9b4d2664411c7d60cf96d37e76279e161c89d109d99cd36dc420fce2a7b2b", unhex "74b9ad0db39cd92c2d15eb13d92ca3457a56e2f4165e342b151ba07fd678557a") =
      (unhex "18316596d12dfca5f05c3d043c626a24f93fb822113f8cbd6f5087fd71b2a531", unhex "8ce7ab25134c3e16c9577421718c572435c25393e8e02a1680dfba133a5b6221") := by
  decide +kernel

set_option maxRecDepth 100000 in
theorem iter_chunk9 :
    iterX 100 (unhex "18316596d12dfca5f05c3d043c626a24f93fb822113f8cbd6f5087fd71b2a531", unhex "8ce7ab25134c3e16c9577421718c572435c25393e8e02a1680dfba133a5b6221") =
      (unhex "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51", unhex "e4ba7df230e7574d397d88e1e18069d405dd71c6a286086dda6cc54d04f69a18") := by
  decide +kernel

/-- **RFC 7748 section 5.2: after 1000 iterations, `k` is `684cf59b…532c51`.** -/
theorem rfc7748_iter1000 :
    (iterX 1000 (basePoint, basePoint)).1 =
      unhex "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51" := by
  show (iterX (100 + 100 + 100 + 100 + 100 + 100 + 100 + 100 + 100 + 100) (basePoint, basePoint)).1 = _
  simp only [iterX_add]
  rw [iter_chunk0, iter_chunk1, iter_chunk2, iter_chunk3, iter_chunk4, iter_chunk5, iter_chunk6,
    iter_chunk7, iter_chunk8, iter_chunk9]

end PqTlsn.Spec.X25519
