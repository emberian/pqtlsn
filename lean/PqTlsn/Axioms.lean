import PqTlsn.Circuit.Sha256
import PqTlsn.Circuit.Agree
import PqTlsn.Circuit.Aes
import PqTlsn.Circuit.AppStage
import PqTlsn.Circuit.Arith
import PqTlsn.Circuit.ChaCha20
import PqTlsn.Circuit.Decode
import PqTlsn.Circuit.Gf128
import PqTlsn.Circuit.Gf128Pub
import PqTlsn.Circuit.GcmCheck
import PqTlsn.Circuit.Handshake
import PqTlsn.Circuit.Hybrid
import PqTlsn.Circuit.Hybrid384
import PqTlsn.Circuit.Kdf
import PqTlsn.Circuit.Keccak
import PqTlsn.Circuit.KeyUpdate
import PqTlsn.Circuit.MulMod
import PqTlsn.Circuit.Release
import PqTlsn.Circuit.RequestTag
import PqTlsn.Circuit.RespCheck
import PqTlsn.Circuit.Resumption
import PqTlsn.Circuit.Sha512
import PqTlsn.Circuit.Stages384
import PqTlsn.Circuit.Text
import PqTlsn.Spec.Wire

/-! The axioms of every theorem `EmitCircuits.lean` names beside an emitted circuit or program
(expected: at most `propext`, `Classical.choice`, `Quot.sound`). Printed on every build and
checked by `ci/lean_axioms.py`, which also requires every theorem the emitter names to be here.
The last lines are declarations `README.md` and `docs/DESIGN.md` cite that the emitter does not
name (`ci/lean_citations.py` requires every cited name to be printed here or in the games' file). -/

#print axioms PqTlsn.Circuit.Agree.differ_eval
#print axioms PqTlsn.Circuit.Aes.cipher_circuit_eval
#print axioms PqTlsn.Circuit.Aes.expand_circuit_eval
#print axioms PqTlsn.Circuit.AppStage.appStage_eval
#print axioms PqTlsn.Circuit.AppStage.satsCommit_eval
#print axioms PqTlsn.Circuit.AppStage.catsCommit_eval
#print axioms PqTlsn.Circuit.Arith.add_circuit_eval
#print axioms PqTlsn.Circuit.Arith.addMod_circuit_eval
#print axioms PqTlsn.Circuit.Arith.cbdCount_circuit_eval
#print axioms PqTlsn.Circuit.Arith.printable_circuit_eval
#print axioms PqTlsn.Circuit.Arith.subMod_circuit_eval
#print axioms PqTlsn.Circuit.ChaCha20.chacha_circuit_eval
#print axioms PqTlsn.Circuit.Decode.decode_n2_k6
#print axioms PqTlsn.Circuit.Decode.decode_n3_k6
#print axioms PqTlsn.Circuit.Decode.decode_n4_k7
#print axioms PqTlsn.Circuit.Decode.decode_n5_k7
#print axioms PqTlsn.Circuit.GcmCheck.gcm_key_eval
#print axioms PqTlsn.Circuit.GcmCheck.gcm_record_eval
#print axioms PqTlsn.Circuit.GcmCheck.gcm_tag_eval
#print axioms PqTlsn.Circuit.GcmCheck.gcm_tag_is_sp800_38d
#print axioms PqTlsn.Circuit.GcmCheck.gcm_tail_eval
#print axioms PqTlsn.Circuit.Gf128.gf128_circuit_eval
#print axioms PqTlsn.Circuit.Gf128Pub.gf128pub_circuit_eval
#print axioms PqTlsn.Circuit.Handshake.handshake_eval
#print axioms PqTlsn.Circuit.Hybrid.hybrid_eval
#print axioms PqTlsn.Circuit.Hybrid384.hybrid384_eval
#print axioms PqTlsn.Circuit.Keccak.keccak_circuit_eval
#print axioms PqTlsn.Circuit.KeyUpdate.keyUpdate_eval
#print axioms PqTlsn.Circuit.MulMod.mulMod_circuit_eval
#print axioms PqTlsn.Circuit.Release.mask_eval
#print axioms PqTlsn.Circuit.Release.padCommit_eval
#print axioms PqTlsn.Circuit.Release.release_eval
#print axioms PqTlsn.Circuit.Release.maskedCommit_eval
#print axioms PqTlsn.Circuit.RequestTag.and2_circuit_eval
#print axioms PqTlsn.Circuit.RequestTag.eq_circuit_eval
#print axioms PqTlsn.Circuit.RequestTag.gate_circuit_eval
#print axioms PqTlsn.Circuit.RequestTag.reqTag_eval
#print axioms PqTlsn.Circuit.RespCheck.respFold_eval
#print axioms PqTlsn.Circuit.RespCheck.respGate_eval
#print axioms PqTlsn.Circuit.RespCheck.respKeyUpdate_eval
#print axioms PqTlsn.Circuit.RespCheck.respMac_eval
#print axioms PqTlsn.Circuit.RespCheck.respRecord_eval
#print axioms PqTlsn.Circuit.Resumption.inner_eval
#print axioms PqTlsn.Circuit.Resumption.outer_eval
#print axioms PqTlsn.Circuit.Resumption.trafficKeys_eval
#print axioms PqTlsn.Circuit.Sha256.sha256_circuit_eval
#print axioms PqTlsn.Circuit.Sha512.sha512_circuit_eval
#print axioms PqTlsn.Circuit.Stages384.app384_eval
#print axioms PqTlsn.Circuit.Stages384.hs384_eval
#print axioms PqTlsn.Circuit.Stages384.keyUpdate384_eval
#print axioms PqTlsn.Spec.Gf128.ghashV_eq_ghash
#print axioms PqTlsn.Spec.Keccak.keccak256Sponge_eq
#print axioms PqTlsn.Spec.Wire.parse_encode
#print axioms PqTlsn.Spec.Wire.encode_length
