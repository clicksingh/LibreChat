# CBHR AI recovery closeout - 2026-12-09

Status: emergency document-processing and generation-shutdown repair closed at technical/operational acceptance. Staff acceptance and automatic crash recovery remain distinct follow-up gates.

## Accepted runtime
- LibreChat cbhr-ai:shared-policy-699b565c-20261209, digest sha256:f46cb67b4408b99ff15f2723b5c0967072ee3896b5400bc84cf33e8ebca00cc6.
- CodeAPI cbhr-codeapi:input-policy-07e8c68-20261209, digest sha256:89d9bce057bc8c9b45adbdee0f1017e99a04d02ac8c55b4e0e843c2cabdc8db4.
- Runtime source 699b565c and 07e8c68; operations 0d74b7f0. Later documentation commits do not change runtime.
- CB Bridge 1.2.3 signed MSI SHA256 21C817158DFFF09FEFBCF4AD89D66DAF642D534875443136F33BE7D17092B7D1; source e1806dd.

## Acceptance
150 shutdown/startup/replacement tests, 69 resource/policy tests, 10 CodeAPI tests, 10 Bridge tests, signed packaged UI preview. Actual affected document: 9 historical records, 8 byte-attested grants, 1 scratch exclusion; 7,891,820 bytes, 93 renderable pages. Signed synthetic 42,926,116-byte PDF import, generated output and second scoped execution passed; unauthorized source denied 403. Test account deleted; scoped workdirs follow retention. Maintenance-fenced deployments, both health endpoints and durable pins verified. Isolated SIGKILL exact-epoch recovery with evidence snapshot and explicit retry passed; live-owner refusal verified. No user data edited or messages sent.

## Operations
Tech SSH: restore ProgramData per fresh Xpose process; existing codex-ai alias, keep host verification. See Desktop/Scripts/CBHR-AI-SSH-ACCESS.md.
Server authority: /opt/cbhr-ai/ops/RECOVERY-BASELINE-20261209.md. Use /opt/cbhr-ai/ops/with-generation-maintenance.py, preserve admission mount and complete service-specific Compose chains, compare rendered config, verify both health endpoints and cross-service file policy parity. Never run bare compose up with incomplete overrides.
Execution limits and formats must match across services. Preserve tenant, owner, source, digest, isolation and revocation checks. Generic upload/download eligibility is separate.
Offline recovery: /opt/cbhr-ai/ops/crash-recovery/README.md. Exact stopped, unrestarted owner proof required. Never clear jobs, leases, receipts or replay tools blindly.

## Remaining separate acceptance gates
- Staff retry in existing conversation not observed.
- Elevated Bridge MSI upgrade and authenticated pairing/live tool run on designated staff pilot. Tech still 1.2.2; no elevation in Xpose.
- Automatic recovery after owner already restarted/replaced requires durable generation-owner identity. Current offline recovery is operator-only.
- Full authenticated browser workflow remains distinct from signed backend canary.

## Source and evidence
Tech LibreChat: C:/Users/Aryan/Desktop/codellm/librechat-b1-file-contract-20261208, fix/b1-file-contract-20261208.
Tech Bridge: C:/Users/Aryan/Desktop/codellm/cbhr-pc-bridge-1.2.3-reliability-20261209, fix/pcbridge-terminal-reliability-20261209 (no configured remote).
Server LibreChat: /opt/cbhr-ai/librechat-wt-b1-file-contract-20261208.
Server CodeAPI: /opt/cbhr-ai/codeapi-wt-docstack-20261209, published fix/codeapi-shared-input-policy-20261209.
Evidence: /opt/cbhr-ai/backups/shared-policy-699b565c-20261209, codeapi-input-policy-07e8c68-20261209, admission-aff94a58-20261209, crash-recovery-20261209.
Historical docs and worktrees are not current authority. Keep dirty/divergent sources, rollback assets and live dependencies. Cleanup manifests in /opt/cbhr-ai/ops/closeout-20261209 and Tech CBHR-AI-CLOSEOUT-20261209.
