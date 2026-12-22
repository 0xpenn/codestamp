# DemoVault Security Audit (Testnet Demo)

- **Target Contract ID:** `CDBYBYF2IKAT2ZOPUZHRSTQTWK2UQONT2AH3CIWQZBTZVSHO3LE4PJTL`
- **Wasm Hash:** `d0ac15f8681bc75583314a89210684096b3462b2d37a77f91c88be24d849dcf9`
- **Network:** Stellar Testnet (deliberately vulnerable demo target — do not deploy to mainnet)

## Findings Summary
- Critical: 0
- High: 1
- Medium: 0
- Low: 1
- Informational: 1

## Findings
1. **[High] Missing authorization in `withdraw`:** `withdraw` never calls `user.require_auth()`. Any caller can pass another user's address and subtract from their balance.
2. **[Low] Unvalidated amount in `deposit`:** `deposit` accepts zero or negative `amount` values, allowing callers to reduce a balance via `deposit`.
3. **[Informational] Missing persistent storage TTL extension:** Neither `deposit` nor `withdraw` calls `extend_ttl` on user balance entries, so inactive balances can archive.