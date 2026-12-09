# CBHR crash recovery (operator-only)
The exact epoch helper was verified after a real SIGKILL in disposable Redis.
It backs up stream-local Redis evidence before CAS terminalization, never replays
tools, never clears predecessor receipts, and never treats a timeout as proof
of owner death. The live production refusal test passed.
Use only for a proven stopped original production container with automatic
restart disabled. Confirm interrupted external effects and preserved artifacts
before invocation. Requires exact full Docker ID, stream ID and millisecond
epoch within the proven owner lifetime:
  recover-offline.py --owner-container-id ID --stream-id STREAM --epoch EPOCH --reviewed-uncertain-effects
The script refuses live/restarted owners, unexpected Redis topology, unresolved
replacement receipts, epoch mismatches and existing maintenance fences. It
leaves the admission fence closed. Do not remove stale leases until ownership
of all prior handlers is independently established; do not restore Redis dumps
automatically. Verify recovery, restore original restart policy, start the API,
verify readiness and only then reopen admissions. Automatic crash recovery of
an already restarted/replaced worker is deliberately NOT implemented; it
requires a durable per-epoch owner identity and separate proof of death.
