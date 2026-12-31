#![cfg(test)]

//! Focused regression tests for bounded credential-root backfill (#1758).

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Events as _},
    Address, BytesN, Env,
};

fn b32(env: &Env, value: u8) -> BytesN<32> {
    BytesN::from_array(env, &[value; 32])
}

fn setup_registry() -> (Env, Address, HarpocratesRegistryClient<'static>, Address) {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(HarpocratesRegistry, ());
    let client = HarpocratesRegistryClient::new(&env, &contract_id);
    let admin = Address::generate(&env);

    client.init(&admin);

    (env, contract_id, client, admin)
}

fn roots(env: &Env, start: u8, count: u32) -> SorobanVec<BytesN<32>> {
    let mut result = SorobanVec::new(env);

    for offset in 0..count {
        result.push_back(b32(env, start.wrapping_add(offset as u8)));
    }

    result
}

fn read_queue(env: &Env, contract_id: &Address) -> Option<SorobanVec<BytesN<32>>> {
    env.as_contract(contract_id, || {
        env.storage()
            .persistent()
            .get(&DataKey::CredentialRootsBackfillQueue)
    })
}

fn read_cursor(env: &Env, contract_id: &Address) -> Option<u32> {
    env.as_contract(contract_id, || {
        env.storage()
            .persistent()
            .get(&DataKey::CredentialRootsBackfillCursor)
    })
}

#[test]
fn test_backfill_staging_deduplicates_roots() {
    let (env, contract_id, client, admin) = setup_registry();

    let root_a = b32(&env, 0x11);
    let root_b = b32(&env, 0x22);

    let mut staged = SorobanVec::new(&env);
    staged.push_back(root_a.clone());
    staged.push_back(root_b.clone());
    staged.push_back(root_a.clone());

    client.stage_credential_roots_backfill(&admin, &staged);

    let queue = read_queue(&env, &contract_id).unwrap();

    assert_eq!(queue.len(), 2);
    assert_eq!(queue.get(0).unwrap(), root_a);
    assert_eq!(queue.get(1).unwrap(), root_b);
}

#[test]
fn test_backfill_staging_skips_already_indexed_roots() {
    let (env, contract_id, client, admin) = setup_registry();

    let indexed_root = b32(&env, 0x31);
    let new_root = b32(&env, 0x32);

    client.add_credential_root(&admin, &indexed_root, &b32(&env, 0xAA));

    let mut staged = SorobanVec::new(&env);
    staged.push_back(indexed_root);
    staged.push_back(new_root.clone());

    client.stage_credential_roots_backfill(&admin, &staged);

    let queue = read_queue(&env, &contract_id).unwrap();

    assert_eq!(queue.len(), 1);
    assert_eq!(queue.get(0).unwrap(), new_root);
}

#[test]
fn test_backfill_staging_rejects_oversized_batch() {
    let (env, contract_id, client, admin) = setup_registry();

    let oversized = roots(&env, 1, MAX_ROOTS_BACKFILL_BATCH + 1);

    let result = client.try_stage_credential_roots_backfill(&admin, &oversized);

    assert!(result.is_err());
    assert!(read_queue(&env, &contract_id).is_none());
}

#[test]
fn test_backfill_processes_no_more_than_one_batch_per_upgrade() {
    let (env, contract_id, client, admin) = setup_registry();

    // Stage one more root than a batch, over two calls (each call is capped).
    client.stage_credential_roots_backfill(&admin, &roots(&env, 1, MAX_ROOTS_BACKFILL_BATCH));
    client.stage_credential_roots_backfill(
        &admin,
        &roots(&env, 1 + MAX_ROOTS_BACKFILL_BATCH as u8, 1),
    );

    client.upgrade_storage(&admin);

    assert_eq!(client.get_credential_root_count(), MAX_ROOTS_BACKFILL_BATCH);

    assert_eq!(
        read_cursor(&env, &contract_id),
        Some(MAX_ROOTS_BACKFILL_BATCH)
    );
}

#[test]
fn test_backfill_removes_queue_and_cursor_when_complete() {
    let (env, contract_id, client, admin) = setup_registry();

    let staged = roots(&env, 1, 3);
    client.stage_credential_roots_backfill(&admin, &staged);

    client.upgrade_storage(&admin);

    assert_eq!(client.get_credential_root_count(), 3);
    assert!(read_queue(&env, &contract_id).is_none());
    assert!(read_cursor(&env, &contract_id).is_none());
}

#[test]
fn test_backfill_is_idempotent_for_already_indexed_roots() {
    let (env, _contract_id, client, admin) = setup_registry();

    let existing_root = b32(&env, 0x51);
    client.add_credential_root(&admin, &existing_root, &b32(&env, 0xBB));

    let mut staged = SorobanVec::new(&env);
    staged.push_back(existing_root);
    staged.push_back(b32(&env, 0x52));

    client.stage_credential_roots_backfill(&admin, &staged);
    client.upgrade_storage(&admin);

    assert_eq!(client.get_credential_root_count(), 2);
}

#[test]
fn test_backfill_staging_emits_newly_staged_count() {
    let (env, _contract_id, client, admin) = setup_registry();

    client.stage_credential_roots_backfill(&admin, &roots(&env, 1, 3));
    // Two of these are already queued, so only one is newly staged.
    client.stage_credential_roots_backfill(&admin, &roots(&env, 2, 3));

    let all = env.events().all();
    let event = all
        .events()
        .iter()
        .find(|e| {
            let topics = event_test_utils::symbol_topics(e);
            topics.len() == 2 && topics[0] == "credroot" && topics[1] == "staged"
        })
        .expect("staged event");
    let soroban_sdk::xdr::ContractEventBody::V0(body) = &event.body;
    assert_eq!(body.data, soroban_sdk::xdr::ScVal::U32(1));
}

#[test]
fn test_backfill_staging_rejects_queue_beyond_total_capacity() {
    let (env, _contract_id, client, admin) = setup_registry();

    let batches = MAX_ROOTS_BACKFILL_QUEUE / MAX_ROOTS_BACKFILL_BATCH;
    for batch in 0..batches {
        let start = (batch * MAX_ROOTS_BACKFILL_BATCH) as u8;
        client
            .stage_credential_roots_backfill(&admin, &roots(&env, start, MAX_ROOTS_BACKFILL_BATCH));
    }

    let mut extra = SorobanVec::new(&env);
    let mut bytes = [0u8; 32];
    bytes[1] = 1; // distinct from every root staged above
    extra.push_back(BytesN::from_array(&env, &bytes));
    let result = client.try_stage_credential_roots_backfill(&admin, &extra);
    assert!(
        result.is_err(),
        "queue beyond MAX_ROOTS_BACKFILL_QUEUE must be rejected"
    );
}
