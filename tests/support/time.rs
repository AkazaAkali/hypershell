// Test harness scheduling allowance only; production deadlines are unchanged.
fn test_timeout(seconds: u64) -> std::time::Duration {
    let scale = std::env::var("HYPERSHELL_TEST_TIMEOUT_SCALE")
        .map(|value| value.parse::<u64>().expect("HYPERSHELL_TEST_TIMEOUT_SCALE must be an integer from 1 to 10"))
        .unwrap_or(1);
    assert!((1..=10).contains(&scale), "HYPERSHELL_TEST_TIMEOUT_SCALE must be an integer from 1 to 10");
    std::time::Duration::from_secs(seconds * scale)
}
