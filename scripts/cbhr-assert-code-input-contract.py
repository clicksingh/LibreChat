#!/usr/bin/env python3
"""Fail closed on execution-policy drift between deployed services."""
import json,re,subprocess
def run(*a):return subprocess.check_output(a,text=True)
lc=run('docker','exec','LibreChat','cat','/app/packages/data-provider/src/codeInputPolicy.ts')
ca=run('docker','exec','codeapi','cat','/app/server.js')
left=re.search(r'const CODE_INPUT_TYPE = (/.+?/i);',lc)
right=re.search(r'const SCOPED_IMPORT_EXT = (/.+?/i);',ca)
if not left or not right or left.group(1)!=right.group(1):
    raise RuntimeError('signed execution extension policy drift')
if 'const MAX_SCOPED_IMPORT_BYTES = MAX_FILE_SIZE;' not in ca:
    raise RuntimeError('signed import limit not tied to CodeAPI upload limit')
a=int(run('docker','exec','LibreChat','node','-e','const p=require("librechat-data-provider"); console.log(p.getCodeInputMaxBytes(process.env.CODEAPI_FILE_MAX_BYTES))').strip())
b=int(run('docker','exec','codeapi','node','-e','console.log(parseInt(process.env.MAX_FILE_SIZE || (50 << 20),10))').strip())
if a<=0 or a!=b:
    raise RuntimeError('signed execution byte policy drift')
print('CODE_INPUT_CONTRACT_PASS',a)
