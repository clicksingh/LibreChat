#!/usr/bin/env python3
"""Run a controlled deployment while the shared admission fence is closed.
Single-host CBHR topology only. No automatic stale-lease deletion.
If a deployment fails, retain the fence for operator-led recovery.
"""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys

DIRECTORY = Path('/opt/cbhr-ai/ops/generation-admission')
CONTAINER_DIRECTORY = '/app/ops/generation-admission'
PREFLIGHT = '/opt/cbhr-ai/ops/assert-generation-idle.py'

def verify_fence_enabled():
    d = json.loads(subprocess.check_output(['docker', 'inspect', 'LibreChat']))[0]
    if not d['State']['Running']:
        raise RuntimeError('LibreChat not running')
    if f'CBHR_GENERATION_ADMISSION_DIR={CONTAINER_DIRECTORY}' not in d['Config']['Env']:
        raise RuntimeError('generation admission not enabled in running container')
    if not any(m['Source'] == str(DIRECTORY) and m['Destination'] == CONTAINER_DIRECTORY and m['RW']
               for m in d['Mounts']):
        raise RuntimeError('shared admission directory not mounted')

def main(command):
    if not command:
        raise RuntimeError('provide deployment command after --')
    with (DIRECTORY / 'operator.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        verify_fence_enabled()
        marker = DIRECTORY / 'closed'
        marker.mkdir()  # Fails if another operation closed the fence; never steal it.
        command_started = False
        healthy = False
        try:
            leases = list((DIRECTORY / 'leases').iterdir())
            if leases:
                print(f'DEPLOY_BLOCKED: {len(leases)} in-flight admissions')
                return 3
            rc = subprocess.run([PREFLIGHT], check=False).returncode
            if rc:
                return rc
            command_started = True
            subprocess.run(command, check=True)
            verify_fence_enabled()
            subprocess.run(['curl','-fsS','--max-time','10','-o','/dev/null','http://127.0.0.1:3080/'], check=True)
            subprocess.run(['/opt/cbhr-ai/ops/assert-code-input-contract.py'], check=True)
            healthy = True
            print('MAINTENANCE_CUTOVER_PASS')
            return 0
        finally:
            if not command_started or healthy:
                marker.rmdir()
            else:
                print('FENCE_RETAINED: deployment failed; inspect and recover before reopening', file=sys.stderr)

if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[2:] if sys.argv[1:2] == ['--'] else []))
    except Exception as error:
        print('MAINTENANCE_BLOCKED: ' + str(error), file=sys.stderr)
        sys.exit(4)
