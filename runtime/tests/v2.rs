use sust_runtime::{call_hash, v2, Pubkey};

// Shared with js/v2.test.js. Each input uses a distinct value so this also
// checks the order and endianness of the three consecutive u64 fields.
#[test]
fn sdk_wire_vector() {
    let vault = Pubkey::from_str_const("EJ25Wj8FfMfGvSM4ag6DiaUcwmm5CZWPKgYex8us4E1m");
    let mut d = v2::Domain {
        genesis: &[1; 32],
        program_id: &Pubkey::new_from_array([2; 32]),
        vault: &vault,
        version: 0x0807060504030201,
        nonce: 0x1817161514131211,
        expiry: 0x2827262524232221,
        purpose: 0,
        algorithm: 2,
    };
    let payload = call_hash(&[5, 1]);
    let expected = d.message(&payload);
    let hex: String = expected.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, "fc7575587c6eb74b9b5a0149387632338e81a41b8bc802a0504e7b3ed5e73b1f");
    d.genesis = &[9; 32];
    assert_ne!(expected, d.message(&payload));
    d.genesis = &[1; 32];
    d.nonce += 1;
    assert_ne!(expected, d.message(&payload));
    d.nonce -= 1;
    d.algorithm = 1;
    assert_ne!(expected, d.message(&payload));
}
