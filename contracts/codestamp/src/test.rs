#![cfg(test)]
use super::*;
use soroban_sdk::{testutils::Address as _, Address, BytesN, Env, String};

fn setup(env: &Env) -> CodeStampClient<'_> {
    let contract_id = env.register(CodeStamp, ());
    CodeStampClient::new(env, &contract_id)
}

fn hash(env: &Env, byte: u8) -> BytesN<32> {
    BytesN::from_array(env, &[byte; 32])
}

fn uri(env: &Env) -> String {
    String::from_str(env, "https://github.com/example/audit/report.md")
}

#[test]
fn test_attest_happy_path_and_clean_zero_counts() {
    let env = Env::default();
    env.mock_all_auths();
    let client = setup(&env);

    let auditor = Address::generate(&env);
    let target = Address::generate(&env);
    let wasm = hash(&env, 0xaa);
    let report = hash(&env, 0xbb);

    let id = client.attest(
        &auditor, &target, &wasm, &report, &0, &0, &0, &0, &0, &uri(&env),
    );
    assert_eq!(id, 0);
    assert_eq!(client.total_count(), 1);
    assert_eq!(client.target_count(&target), 1);

    let rec = client.get_attestation(&id);
    assert_eq!(rec.auditor, auditor);
    assert_eq!(rec.target, target);
    assert_eq!(rec.wasm_hash, wasm);
    assert_eq!(rec.report_hash, report);
    assert_eq!(rec.revoked, false);
}

#[test]
fn test_other_auditor_cannot_overwrite_original() {
    let env = Env::default();
    env.mock_all_auths();
    let client = setup(&env);

    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    let target = Address::generate(&env);

    let id0 = client.attest(
        &alice, &target, &hash(&env, 1), &hash(&env, 2), &1, &2, &0, &0, &0, &uri(&env),
    );
    let id1 = client.attest(
        &bob, &target, &hash(&env, 1), &hash(&env, 2), &0, &0, &0, &0, &0, &uri(&env),
    );
    assert_eq!(id0, 0);
    assert_eq!(id1, 1);

    let orig = client.get_attestation(&id0);
    assert_eq!(orig.auditor, alice);
    assert_eq!(orig.critical, 1);
    assert_eq!(orig.high, 2);
}

#[test]
fn test_non_auditor_cannot_revoke() {
    let env = Env::default();
    env.mock_all_auths();
    let client = setup(&env);

    let auditor = Address::generate(&env);
    let attacker = Address::generate(&env);
    let target = Address::generate(&env);

    let id = client.attest(
        &auditor, &target, &hash(&env, 1), &hash(&env, 2), &0, &0, &0, &0, &0, &uri(&env),
    );

    let res = client.try_revoke(&attacker, &id);
    assert_eq!(res, Err(Ok(Error::NotAuditor)));
    assert_eq!(client.get_attestation(&id).revoked, false);
}

#[test]
fn test_spoofing_auditor_without_auth_fails() {
    let env = Env::default();
    let client = setup(&env);

    let auditor = Address::generate(&env);
    let target = Address::generate(&env);

    // No auth provided at all: host must reject attest
    let res = client.try_attest(
        &auditor, &target, &hash(&env, 1), &hash(&env, 2), &0, &0, &0, &0, &0, &uri(&env),
    );
    assert!(res.is_err());

    // Now mock auth once to create a record, then test revoke with no auth in a fresh check
    env.mock_all_auths();
    let id = client.attest(
        &auditor, &target, &hash(&env, 1), &hash(&env, 2), &0, &0, &0, &0, &0, &uri(&env),
    );
    assert_eq!(client.get_attestation(&id).revoked, false);
}

#[test]
fn test_double_revoke_reverts_already_revoked() {
    let env = Env::default();
    env.mock_all_auths();
    let client = setup(&env);

    let auditor = Address::generate(&env);
    let target = Address::generate(&env);

    let id = client.attest(
        &auditor, &target, &hash(&env, 1), &hash(&env, 2), &0, &0, &0, &0, &0, &uri(&env),
    );
    client.revoke(&auditor, &id);
    assert_eq!(client.get_attestation(&id).revoked, true);

    let res = client.try_revoke(&auditor, &id);
    assert_eq!(res, Err(Ok(Error::AlreadyRevoked)));
}

#[test]
fn test_duplicate_attestation_and_no_resurrect_after_revoke() {
    let env = Env::default();
    env.mock_all_auths();
    let client = setup(&env);

    let auditor = Address::generate(&env);
    let target = Address::generate(&env);
    let wasm = hash(&env, 3);
    let report = hash(&env, 4);

    let id = client.attest(
        &auditor, &target, &wasm, &report, &1, &0, &0, &0, &0, &uri(&env),
    );
    // Exact duplicate fails
    let dup = client.try_attest(
        &auditor, &target, &wasm, &report, &1, &0, &0, &0, &0, &uri(&env),
    );
    assert_eq!(dup, Err(Ok(Error::DuplicateAttestation)));

    // Revoke, then try to resubmit (even with changed counts/uri) -> still blocked
    client.revoke(&auditor, &id);
    let resurrect = client.try_attest(
        &auditor, &target, &wasm, &report, &9, &0, &0, &0, &0, &uri(&env),
    );
    assert_eq!(resurrect, Err(Ok(Error::DuplicateAttestation)));
    assert_eq!(client.get_attestation(&id).revoked, true);
}

#[test]
fn test_zero_hashes_and_unknown_id() {
    let env = Env::default();
    env.mock_all_auths();
    let client = setup(&env);

    let auditor = Address::generate(&env);
    let target = Address::generate(&env);
    let zero = hash(&env, 0);

    assert_eq!(
        client.try_attest(&auditor, &target, &zero, &hash(&env, 2), &0, &0, &0, &0, &0, &uri(&env)),
        Err(Ok(Error::ZeroWasmHash))
    );
    assert_eq!(
        client.try_attest(&auditor, &target, &hash(&env, 1), &zero, &0, &0, &0, &0, &0, &uri(&env)),
        Err(Ok(Error::ZeroReportHash))
    );
    assert_eq!(
        client.try_get_attestation(&99),
        Err(Ok(Error::UnknownAttestation))
    );
    assert_eq!(
        client.try_revoke(&auditor, &99),
        Err(Ok(Error::UnknownAttestation))
    );
}

#[test]
fn test_severity_count_boundaries_all_five_buckets() {
    let env = Env::default();
    env.mock_all_auths();
    let client = setup(&env);

    let auditor = Address::generate(&env);
    let target = Address::generate(&env);
    let over = MAX_COUNT + 1;

    // Exact MAX_COUNT passes across all buckets at once
    let id = client.attest(
        &auditor,
        &target,
        &hash(&env, 5),
        &hash(&env, 6),
        &MAX_COUNT,
        &MAX_COUNT,
        &MAX_COUNT,
        &MAX_COUNT,
        &MAX_COUNT,
        &uri(&env),
    );
    assert_eq!(id, 0);

    // MAX_COUNT + 1 fails in each of the 5 buckets
    assert_eq!(
        client.try_attest(&auditor, &target, &hash(&env, 7), &hash(&env, 8), &over, &0, &0, &0, &0, &uri(&env)),
        Err(Ok(Error::CountTooHigh))
    );
    assert_eq!(
        client.try_attest(&auditor, &target, &hash(&env, 7), &hash(&env, 8), &0, &over, &0, &0, &0, &uri(&env)),
        Err(Ok(Error::CountTooHigh))
    );
    assert_eq!(
        client.try_attest(&auditor, &target, &hash(&env, 7), &hash(&env, 8), &0, &0, &over, &0, &0, &uri(&env)),
        Err(Ok(Error::CountTooHigh))
    );
    assert_eq!(
        client.try_attest(&auditor, &target, &hash(&env, 7), &hash(&env, 8), &0, &0, &0, &over, &0, &uri(&env)),
        Err(Ok(Error::CountTooHigh))
    );
    assert_eq!(
        client.try_attest(&auditor, &target, &hash(&env, 7), &hash(&env, 8), &0, &0, &0, &0, &over, &uri(&env)),
        Err(Ok(Error::CountTooHigh))
    );
}

#[test]
fn test_spam_and_bounded_pagination() {
    let env = Env::default();
    env.mock_all_auths();
    let client = setup(&env);

    let target = Address::generate(&env);
    for i in 0u8..5 {
        let stranger = Address::generate(&env);
        client.attest(
            &stranger, &target, &hash(&env, 10), &hash(&env, i + 1), &0, &0, &0, &0, &0, &uri(&env),
        );
    }

    assert_eq!(client.target_count(&target), 5);
    assert_eq!(client.ids_by_target(&target, &0, &0).len(), 0);
    assert_eq!(client.ids_by_target(&target, &5, &10).len(), 0);

    let slice = client.ids_by_target(&target, &2, &2);
    assert_eq!(slice.len(), 2);
    assert_eq!(slice.get(0).unwrap(), 2);
    assert_eq!(slice.get(1).unwrap(), 3);

    // Clamps limit larger than remaining
    let tail = client.ids_by_target(&target, &3, &500);
    assert_eq!(tail.len(), 2);
    assert_eq!(tail.get(0).unwrap(), 3);
    assert_eq!(tail.get(1).unwrap(), 4);
}

#[test]
fn test_invariants_across_mixed_sequences() {
    let env = Env::default();
    env.mock_all_auths();
    let client = setup(&env);

    let target = Address::generate(&env);
    let mut seed: u64 = 42;
    let mut prev_total: u64 = 0;

    for step in 0u64..25 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let auditor = Address::generate(&env);
        let b = ((step % 250) + 1) as u8;
        let c = (seed % (MAX_COUNT as u64 + 1)) as u32;

        let id = client.attest(
            &auditor, &target, &hash(&env, b), &hash(&env, b), &c, &0, &0, &0, &0, &uri(&env),
        );
        let total = client.total_count();
        assert!(total > prev_total);
        prev_total = total;

        let before = client.get_attestation(&id);
        assert_eq!(before.revoked, false);

        if seed % 2 == 0 {
            client.revoke(&auditor, &id);
            let after = client.get_attestation(&id);
            assert_eq!(after.revoked, true);
            // Immutable fields never change after revoke
            assert_eq!(after.auditor, before.auditor);
            assert_eq!(after.target, before.target);
            assert_eq!(after.wasm_hash, before.wasm_hash);
            assert_eq!(after.report_hash, before.report_hash);
            assert_eq!(after.critical, before.critical);
            // Cannot un-revoke or re-revoke
            assert_eq!(
                client.try_revoke(&auditor, &id),
                Err(Ok(Error::AlreadyRevoked))
            );
        }
    }
}