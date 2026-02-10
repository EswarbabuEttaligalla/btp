# Hybrid ECC + PQC IoT Security Framework (BTP)

## Overview
This project implements a hardened IoT security architecture for medical sensor communication using:
- Hybrid key agreement: ECC (secp256r1) + ML-KEM/Kyber backend.
- Session encryption: AES-256-GCM (authenticated encryption).
- Encrypted storage: per-record DEK wrapped by per-user KEK, versioned KEK lifecycle.
- IDS policy enforcement: request-rate, decryption-failure, replay and unauthorized patterns.
- Replay protection: nonce + timestamp validation with expiry and cleanup.
- Quantum threat analysis: comparative risk view for ECC-only vs hybrid ECC+PQC.

## Security Hardening Implemented

### 1. Secure Account Recovery
- Token-based password recovery replaces insecure re-registration.
- Recovery tokens are cryptographically random (`secrets.token_urlsafe(32)`).
- Only hashed tokens are stored (`sha256(token)`), never plaintext.
- Tokens expire (15 minutes), are single-use, and marked used after reset.
- Reset requires token validation and updates account freeze state safely.
- Simulated secure-channel delivery is supported (server log or optional dev token exposure).

### 2. Operational KEK Rotation Workflow
- KEK versions are persisted with metadata and active/inactive state.
- New KEK version generation: random 256-bit key wrapped by root master key.
- Rotation migration supports:
  - DEK re-wrap for all existing records.
  - Optional payload re-encryption.
  - Backward compatibility through per-record KEK version metadata.
- Rotation jobs are tracked with migration status and failure counts.
- Optional rotation scheduling endpoint is available.

### 3. CSRF + Session Security
- CSRF enforced for all state-changing authenticated and unauthenticated endpoints.
- Origin and Referer checks are enforced.
- Session cookies are `HttpOnly`, `SameSite=Strict`, and `Secure` (configurable by env).
- Session lifetime is bounded (`PERMANENT_SESSION_LIFETIME`).

### 4. Access Control and Ownership
- Auth middleware enforced across sensitive routes.
- User identity is always server-side from session (`g.username`), not client-supplied.
- Data history/protocol retrieval is strictly scoped to authenticated user.
- Dashboard SocketIO events are room-scoped per user (no cross-user data broadcast).

### 5. IDS Policy Engine
- IDS tracks request-rate anomalies and decryption failures by user/device/IP.
- Automatic escalation with severity levels (`low`, `medium`, `high`, `critical`).
- Temporary blocking of IPs/devices/users based on policy thresholds.
- Structured security events are persisted for audit.

### 6. Replay Protection Lifecycle
- Nonce + timestamp checks at ingestion and processing stages.
- Duplicate nonces are blocked with TTL-backed replay cache.
- Mongo path uses unique index to harden against concurrent replay races.
- Periodic cleanup removes expired replay entries.

### 7. Key Management Hardening
- Secrets are generated from secure randomness; no hardcoded static crypto keys.
- Root master and registration secret support environment-driven configuration.
- Key version metadata and migration state are persisted.
- Optional scheduled rotation policy with next-run tracking.

### 8. Concurrency and Multi-user Safety
- Critical key-migration operations protected by lock (`RLock`).
- No global protocol data leakage across users.
- Per-user data retrieval and per-user dashboard event channels enforced.

## Important API Endpoints

### Authentication and Recovery
- `POST /api/signup`
- `POST /api/login`
- `POST /api/logout`
- `POST /api/recovery/request`
- `POST /api/recovery/reset`

### Protocol and Storage
- `POST /api/execute_protocol`
- `GET /api/history`
- `GET /api/protocol_data`

### Security and IDS
- `GET /api/ids_alerts`
- `GET /api/security_events`
- `POST /api/simulate_attack`

### Key Lifecycle
- `GET /api/key_rotation/status`
- `POST /api/key_rotation/rotate`
- `POST /api/key_rotation/schedule`

## Environment Variables
Recommended for strong deployments:
- `APP_SESSION_SECRET`
- `APP_ROOT_MASTER_KEY_HEX`
- `APP_REGISTRATION_SECRET`
- `SESSION_COOKIE_SECURE` (default `true`)
- `EXPOSE_RECOVERY_TOKEN` (set `true` only in controlled demo mode)

## Run
- Smartphone UI: `http://localhost:5000`
- Monitoring dashboard: `http://localhost:8000`

## Security Classification
Current system classification: **Strong secure implementation for BTP academic evaluation**, with production-oriented controls for token recovery, key lifecycle, CSRF/session hardening, IDS enforcement, and replay resilience.
