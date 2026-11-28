use super::Error;

// ---- Display ----

#[test]
fn error_messages_match_expected_text() {
    let cases = [
        (
            Error::InvalidLength {
                expected: 32,
                actual: 31,
            },
            "invalid length: expected 32 bytes, got 31",
        ),
        (
            Error::InvalidEncapsulationKey,
            "encapsulation key fails the FIPS 203 modulus check",
        ),
        (Error::Random, "random number generator failed"),
    ];
    for (error, message) in cases {
        assert_eq!(error.to_string(), message, "{error:?}");
    }
}
