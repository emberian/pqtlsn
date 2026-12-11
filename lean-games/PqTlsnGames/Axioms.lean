import PqTlsnGames.Kem
import PqTlsnGames.Derand
import PqTlsnGames.Attack
import PqTlsnGames.KPke
import PqTlsnGames.MlKemAlgebra
import PqTlsnGames.MlKemShares
import PqTlsnGames.DecodeFailure
import PqTlsnGames.KeySchedule
import PqTlsnGames.Hybrid
import PqTlsnGames.KeyScheduleOpen
import PqTlsnGames.MasterSecret
import PqTlsnGames.HybridX25519

/-! The axioms every headline theorem rests on (expected: `propext`, `Classical.choice`,
`Quot.sound`, nothing else). Printed on every build. -/

#print axioms PqTlsnGames.ind1cca_le
#print axioms PqTlsnGames.ind1cca_le_jmz23
#print axioms PqTlsnGames.zero_queries_no_advantage
#print axioms PqTlsnGames.Toy.unbound_attack_advantage
#print axioms PqTlsnGames.Toy.bound_attack_fails
#print axioms PqTlsnGames.ind1cca_le_col
#print axioms PqTlsnGames.derand_le
#print axioms PqTlsnGames.MlKem.real_bound
#print axioms PqTlsnGames.MlKem.real_derand_bound
#print axioms PqTlsnGames.MlKemAlgebra.ntt_spec
#print axioms PqTlsnGames.MlKemAlgebra.invNtt_ntt
#print axioms PqTlsnGames.MlKemAlgebra.ntt_invNtt
#print axioms PqTlsnGames.MlKemAlgebra.red_toRq
#print axioms PqTlsnGames.MlKemAlgebra.toRq_bijective
#print axioms PqTlsnGames.MlKemAlgebra.toRq_mul
#print axioms PqTlsnGames.MlKemShares.keygen_shares
#print axioms PqTlsnGames.MlKemShares.decaps_shares_sum
#print axioms PqTlsnGames.MlKemShares.byteDecode_byteEncode
#print axioms PqTlsnGames.MlKemShares.joint_message
#print axioms PqTlsnGames.MlKemShares.joint_key
#print axioms PqTlsnGames.MlKemShares.joint_key_honest
#print axioms PqTlsnGames.MlKemShares.shares_are_mlkem
#print axioms PqTlsnGames.MlKemShares.keygen_noise_exact
#print axioms PqTlsnGames.MlKemShares.cbd_shares_coeff
#print axioms PqTlsnGames.MlKemNoise.honest_w
#print axioms PqTlsnGames.MlKemNoise.co_mul_negacyclic
#print axioms PqTlsnGames.DecodeFailure.tail_bound
#print axioms PqTlsnGames.DecodeFailure.good_of_small
#print axioms PqTlsnGames.DecodeFailure.honest_fail_768
#print axioms PqTlsnGames.DecodeFailure.honest_fail_1024
#print axioms PqTlsnGames.DecodeFailure.honest_fail_numbers
#print axioms PqTlsnGames.Pr_lens_le
#print axioms PqTlsnGames.tls_le
#print axioms PqTlsnGames.tls_le_inj
#print axioms PqTlsnGames.MlKem.tls_real_bound
#print axioms PqTlsnGames.MlKem.tls_real_bound_sha256
#print axioms PqTlsnGames.sk_le
#print axioms PqTlsnGames.tls_open_le
#print axioms PqTlsnGames.MlKem.tls_open_real_bound
#print axioms PqTlsnGames.MlKem.tls_open_real_bound_sha256
#print axioms PqTlsnGames.ms_le
#print axioms PqTlsnGames.ms_le_cpa
#print axioms PqTlsnGames.MlKem.ms_real_bound
#print axioms PqTlsnGames.MlKem.ms_real_bound_sha256
#print axioms PqTlsnGames.X25519.sk_le_x25519
#print axioms PqTlsnGames.X25519.x25519Src_rfc7748
