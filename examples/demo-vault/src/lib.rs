#![no_std]
// DELIBERATELY VULNERABLE DEMO TARGET — TESTNET ONLY
use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct DemoVault;

#[contractimpl]
impl DemoVault {
    // Low: accepts zero or negative amounts
    pub fn deposit(env: Env, user: Address, amount: i128) {
        let bal: i128 = env.storage().persistent().get(&user).unwrap_or(0);
        env.storage().persistent().set(&user, &(bal + amount));
    }

    // High: missing `user.require_auth()` — anyone can drain another user's balance
    pub fn withdraw(env: Env, user: Address, amount: i128) -> i128 {
        let bal: i128 = env.storage().persistent().get(&user).unwrap_or(0);
        let next = bal - amount;
        env.storage().persistent().set(&user, &next);
        next
    }
}
