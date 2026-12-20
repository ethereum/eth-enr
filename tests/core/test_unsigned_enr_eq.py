from eth_enr import UnsignedENR
from eth_keys import keys


def test_unsigned_enr_eq_checks_sequence_number():
    pub = keys.PrivateKey(b"\x01" * 32).public_key.to_compressed_bytes()
    kv = {b"id": b"v4", b"secp256k1": pub}

    enr1 = UnsignedENR(sequence_number=1, kv_pairs=kv)
    enr2 = UnsignedENR(sequence_number=2, kv_pairs=kv)
    enr1_dup = UnsignedENR(sequence_number=1, kv_pairs=kv)

    assert enr1 == enr1_dup
    assert hash(enr1) == hash(enr1_dup)
    assert enr1 != enr2
    assert len({enr1, enr2}) == 2
