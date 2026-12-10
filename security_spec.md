# Security Specification — Mighty AI Router Firestore Rules

## 1. Data Invariants
1. **Strict Ownership & PII Isolation (`/users/{userId}`)**:
   - Only an authenticated account owner (`request.auth.uid == userId`) or verified admin (`MojangArcher27@gmail.com` with `email_verified == true`) can read or write `/users/{userId}` and `/users/{userId}/vault/{vaultDocId}`.
   - Cross-user `list` queries on `/users` are denied (`allow list: if false;` for standard users, only `isAdmin()` or strictly owner-scoped).
   - Self-registration MUST enforce `role == 'user'` — users cannot self-assign `role == 'admin'` on creation or escalate `role` on update.
2. **Master Gate & Subcollection Sync (`/users/{userId}/vault/{vaultDocId}`)**:
   - Vault documents cannot exist without a parent `/users/{userId}` document (`exists(...)`).
   - `ownerId` is immutable and strictly equal to `request.auth.uid` and `userId`.
3. **Temporal & Structural Integrity**:
   - `createdAt == request.time` on create and `createdAt == existing().createdAt` on update.
   - `updatedAt == request.time` on create and update.
   - All writes validate exact key sets (`hasAll` + `hasOnly`), string `.size()` bounds, integer bounds, and `^[a-zA-Z0-9_\-]+$` ID regex.
4. **Master-Key Encrypted Gateway Pool (`/gatewayPools/{poolId}`)**:
   - `poolId` MUST be a 64-character SHA-256 hex digest (`^[a-f0-9]{64}$`). `allow list: if false;` prevents any enumeration.
   - Only `get` is permitted for valid 64-char hex SHA-256 IDs so serverless Netlify Functions can fetch the AES-256-GCM encrypted payload (which contains zero PII and is only decryptable with the raw Router Master Key).
   - `create`, `update`, and `delete` strictly require owner authentication (`ownerId == request.auth.uid`), valid parent `/users/{uid}` document, and immutable `ownerId`/`createdAt`.

## 2. The "Dirty Dozen" Adversarial Payloads (Expected: `PERMISSION_DENIED`)
1. **Unauthenticated read on `/users/uid1`**: No `request.auth`.
2. **Cross-user read on `/users/uid2` by `uid1`**: Violates `isOwner(userId)`.
3. **Unverified non-admin access to `/admins/admin1`**: `email_verified == false` fails `isVerifiedUser()`.
4. **Privilege escalation on `/users/uid1` create**: `role: "admin"` by non-admin fails `data.role == 'user'`.
5. **Privilege escalation on `/users/uid1` update**: Mutating `role` from `"user"` to `"admin"` fails `affectedKeys().hasOnly(['displayName', 'updatedAt'])`.
6. **Shadow/Ghost field on `/users/uid1` create**: Adding `isVerified: true` fails `keys().hasOnly(...)`.
7. **UID spoofing on `/users/uid1` create**: Setting `uid: "uid2"` fails `data.uid == request.auth.uid`.
8. **Backdated timestamp on `/users/uid1` create**: `createdAt` not equal to `request.time`.
9. **Oversized `displayName` on `/users/uid1` update**: 500-char string fails `size() <= 80`.
10. **ID Poisoning on `/users/..evil/vault/primary`**: Non-alphanumeric ID fails `isValidId()`.
11. **Orphaned vault write on `/users/uid1/vault/primary`**: Parent `/users/uid1` does not exist, fails Master Gate `exists(...)`.
12. **Vault algorithm tampering / ciphertext overflow**: `alg: "NONE"` or `ct.size() > 120000` fails `isValidEncryptedVault()` and `isValidGatewayPool()`.
13. **Cross-owner overwrite / list enumeration on `/gatewayPools`**: `list` is denied (`if false`) and updating another owner's `poolId` fails `isOwner(existing().ownerId)`.
14. **Gateway public flag spoofing on `/gatewayConfig`**: Only `configId == 'public'` with `masterKeyRequired: bool` is allowed; `list` is denied (`if false`), and non-owners cannot overwrite `gatewayConfig/public`.
