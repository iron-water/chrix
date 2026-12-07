# SPDX-License-Identifier: GPL-2.0-or-later
"""Receipt-validation unit tests; synthetic receipts are never product evidence."""
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest

module=runpy.run_path(str(Path(__file__).with_name('coverage.py')))
LABELS,MARKS,tally=(module[k] for k in ('LABELS','MARKS','tally'))


class Coverage(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.path=Path(tmp.name)/'report.json'
        self.j={'pairs':10,'completeRounds':11,'references':{'unkernel':{'release':'v0.3.0-261202-b033dc7'},'wsl2':{'version':'WSL: 3.0.5.0'}},'rows':[]}
        for i in range(11):
            for label in [v for backend in LABELS.values() for v in backend]:
                wsl=label=='wsl2-amd64';marks=MARKS if wsl else MARKS+['PAIR-GUEST-EXIT=37'];text='\n'.join(marks)+'\n'
                if label.startswith('chrix'):text+='[broker] appContainer=true capabilities=0 jobLimit=1 calls=1 denied=0 exit=0\n'
                elif not wsl:text+='[host] kernel exited: halt (code 0)\n'
                name=f'{i:02d}-{label}.log';raw=text.encode();(self.path.parent/name).write_bytes(raw)
                self.j['rows'].append({'round':i,'backend':label,'log':name,'markers':marks,'logSha256':hashlib.sha256(raw).hexdigest(),'exit':37 if wsl else 0,'valid':True})

    def check(self):
        raw=json.dumps(self.j).encode();self.path.write_bytes(raw);return tally(self.path,hashlib.sha256(raw).hexdigest())

    def test_no_overall_percent(self):
        x=self.check();self.assertIsNone(x['productCoveragePercent']);self.assertEqual(set(x['results']['wsl2']['verifiedHere']),{'process.pipe-cow','compute.scalar-crc'})

    def test_repeated_row_not_a_trial(self):
        self.j['rows'][-1]=self.j['rows'][0]
        with self.assertRaisesRegex(ValueError,'duplicate'):self.check()

    def test_mismatched_log(self):
        (self.path.parent/self.j['rows'][0]['log']).write_bytes(b'not evidence')
        with self.assertRaisesRegex(ValueError,'digest'):self.check()

    def test_not_validated_exit(self):
        self.j['rows'][0]['exit']=1
        with self.assertRaisesRegex(ValueError,'oracle'):self.check()

    def test_different_wsl_baseline(self):
        self.j['references']['wsl2']['version']='3.0.5.01'
        with self.assertRaisesRegex(ValueError,'version'):self.check()


if __name__=='__main__':unittest.main()
