#![no_std]
use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, xdr::ToXdr, Address, Bytes,
    BytesN, Env, String, Vec,
};

/// Sanity ceiling per severity bucket (0 is allowed for a clean audit).
pub const MAX_COUNT: u32 = 1000;

/// Max IDs returned per `ids_by_target` call to bound read work.
pub const MAX_PAGE_LIMIT: u64 = 100;

// ~5s per ledger => ~17,280 ledgers/day
const LEDGERS_PER_DAY: u32 = 17_280;
const TTL_THRESHOLD: u32 = LEDGERS_PER_DAY * 30; // ~30 days
const TTL_EXTEND_TO: u32 = LEDGERS_PER_DAY * 120; // ~120 days

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    ZeroWasmHash = 1,
    ZeroReportHash = 2,
    CountTooHigh = 3,
    DuplicateAttestation = 4,
    UnknownAttestation = 5,
    NotAuditor = 6,
    AlreadyRevoked = 7,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attestation {
    pub auditor: Address,
    pub target: Address,
    pub timestamp: u64,
    pub wasm_hash: BytesN<32>,   // supplied by auditor; live value checked via RPC off-chain
    pub report_hash: BytesN<32>, // SHA-256 of the frozen report.md
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub informational: u32,
    pub revoked: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    NextId,
    Attestation(u64),
    Duplicate(BytesN<32>),
    TargetCount(Address),
    TargetIdAt(Address, u64),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttestedEvent {
    #[topic]
    pub id: u64,
    #[topic]
    pub auditor: Address,
    #[topic]
    pub target: Address,
    pub wasm_hash: BytesN<32>,
    pub report_hash: BytesN<32>,
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub informational: u32,
    pub report_uri: String, // emitted in event only, not stored
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevokedEvent {
    #[topic]
    pub id: u64,
    #[topic]
    pub auditor: Address,
}

#[contract]
pub struct CodeStamp;

fn duplicate_key(
    env: &Env,
    auditor: &Address,
    target: &Address,
    wasm_hash: &BytesN<32>,
    report_hash: &BytesN<32>,
) -> BytesN<32> {
    let mut preimage = Bytes::new(env);
    // Full XDR encoding includes Address variant discriminant (account vs contract)
    preimage.append(&auditor.to_xdr(env));
    preimage.append(&target.to_xdr(env));
    preimage.append(&Bytes::from_slice(env, &wasm_hash.to_array()));
    preimage.append(&Bytes::from_slice(env, &report_hash.to_array()));
    env.crypto().sha256(&preimage).to_bytes()
}

fn check_counts(
    critical: u32,
    high: u32,
    medium: u32,
    low: u32,
    informational: u32,
) -> Result<(), Error> {
    if critical > MAX_COUNT
        || high > MAX_COUNT
        || medium > MAX_COUNT
        || low > MAX_COUNT
        || informational > MAX_COUNT
    {
        return Err(Error::CountTooHigh);
    }
    Ok(())
}

fn bump_persistent(env: &Env, key: &DataKey) {
    env.storage()
        .persistent()
        .extend_ttl(key, TTL_THRESHOLD, TTL_EXTEND_TO);
}

#[contractimpl]
impl CodeStamp {
    #[allow(clippy::too_many_arguments)]
    pub fn attest(
        env: Env,
        auditor: Address,
        target: Address,
        wasm_hash: BytesN<32>,
        report_hash: BytesN<32>,
        critical: u32,
        high: u32,
        medium: u32,
        low: u32,
        informational: u32,
        report_uri: String,
    ) -> Result<u64, Error> {
        auditor.require_auth();

        let zero = BytesN::from_array(&env, &[0u8; 32]);
        if wasm_hash == zero {
            return Err(Error::ZeroWasmHash);
        }
        if report_hash == zero {
            return Err(Error::ZeroReportHash);
        }
        check_counts(critical, high, medium, low, informational)?;

        let dup_hash = duplicate_key(&env, &auditor, &target, &wasm_hash, &report_hash);
        let dup_key = DataKey::Duplicate(dup_hash);
        if env.storage().persistent().has(&dup_key) {
            return Err(Error::DuplicateAttestation);
        }

        let id: u64 = env.storage().instance().get(&DataKey::NextId).unwrap_or(0);
        let next_id = id.checked_add(1).expect("id overflow");

        let record = Attestation {
            auditor: auditor.clone(),
            target: target.clone(),
            timestamp: env.ledger().timestamp(),
            wasm_hash: wasm_hash.clone(),
            report_hash: report_hash.clone(),
            critical,
            high,
            medium,
            low,
            informational,
            revoked: false,
        };

        let att_key = DataKey::Attestation(id);
        let count_key = DataKey::TargetCount(target.clone());
        let t_count: u64 = env.storage().persistent().get(&count_key).unwrap_or(0);
        let idx_key = DataKey::TargetIdAt(target.clone(), t_count);

        env.storage().instance().set(&DataKey::NextId, &next_id);
        env.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);

        env.storage().persistent().set(&dup_key, &true);
        bump_persistent(&env, &dup_key);

        env.storage().persistent().set(&att_key, &record);
        bump_persistent(&env, &att_key);

        env.storage().persistent().set(&idx_key, &id);
        bump_persistent(&env, &idx_key);

        env.storage()
            .persistent()
            .set(&count_key, &t_count.checked_add(1).expect("count overflow"));
        bump_persistent(&env, &count_key);

        AttestedEvent {
            id,
            auditor,
            target,
            wasm_hash,
            report_hash,
            critical,
            high,
            medium,
            low,
            informational,
            report_uri,
        }
        .publish(&env);

        Ok(id)
    }

    pub fn revoke(env: Env, caller: Address, id: u64) -> Result<(), Error> {
        caller.require_auth();

        let att_key = DataKey::Attestation(id);
        let mut record: Attestation = env
            .storage()
            .persistent()
            .get(&att_key)
            .ok_or(Error::UnknownAttestation)?;

        if caller != record.auditor {
            return Err(Error::NotAuditor);
        }
        if record.revoked {
            return Err(Error::AlreadyRevoked);
        }

        record.revoked = true;
        env.storage().persistent().set(&att_key, &record);
        bump_persistent(&env, &att_key);

        RevokedEvent {
            id,
            auditor: record.auditor,
        }
        .publish(&env);

        Ok(())
    }

    pub fn get_attestation(env: Env, id: u64) -> Result<Attestation, Error> {
        env.storage()
            .persistent()
            .get(&DataKey::Attestation(id))
            .ok_or(Error::UnknownAttestation)
    }

    pub fn target_count(env: Env, target: Address) -> u64 {
        env.storage()
            .persistent()
            .get(&DataKey::TargetCount(target))
            .unwrap_or(0)
    }

    pub fn total_count(env: Env) -> u64 {
        env.storage().instance().get(&DataKey::NextId).unwrap_or(0)
    }

    pub fn ids_by_target(env: Env, target: Address, offset: u64, limit: u64) -> Vec<u64> {
        let mut out = Vec::new(&env);
        let count = Self::target_count(env.clone(), target.clone());
        if offset >= count || limit == 0 {
            return out;
        }
        let remaining = count - offset;
        let mut take = if limit < remaining { limit } else { remaining };
        if take > MAX_PAGE_LIMIT {
            take = MAX_PAGE_LIMIT;
        }

        let mut i = 0u64;
        while i < take {
            let key = DataKey::TargetIdAt(target.clone(), offset + i);
            if let Some(id) = env.storage().persistent().get::<DataKey, u64>(&key) {
                out.push_back(id);
            }
            i += 1;
        }
        out
    }
}

#[cfg(test)]
mod test;