"""Small negative controls for the workload evidence parser; no worker, SDK or model needed."""
import json
from pathlib import Path
import runpy
import unittest

h = runpy.run_path(str(Path(__file__).resolve().parents[2]/'tools/chrix-long-workload.py'))


class Evidence(unittest.TestCase):
    def test_cache_import_does_not_count_as_compilation(self):
        files = {'build.x': 'packagefile fmt=/cache/ab/' + 'a'*64 + '-d\n'
                 '/tool/compile -o $WORK/a -p main -pack ./main.go\n'
                 'cp $WORK/a /cache/bb/' + 'b'*64 + '-d # internal\n'
                 "GOROOT='/usr/lib/go-1.26' /tool/link -o $WORK/exe/a.out\n",
                 'build.trace': '[\n{"ph":"B","name":"loading","tid":0,"ts":1}\n,{"ph":'}
        b = h['summarize_go'](files)['stages']['build']
        self.assertEqual((b['cacheImportPackages'], b['compiledPackages'], b['linkInvocations']), (['fmt'], ['main'], 1))
        self.assertEqual(b['archivedPackages'], ['main'])
        self.assertEqual(b['openSpans'], ['loading'])

    def test_cached_or_unstarted_test_is_not_a_pass(self):
        files = {'env.json': '{"GOOS":"linux","GOARCH":"arm64"}', 'initial-cache-entry': '/cache/example-a',
                 'events': ''.join(f'1 {s} {e}\n' for s in ('version', 'build', 'test') for e in ('start', 'exit=0')),
                 'build.x': '/tool/compile -o a -p main ./main.go\n/tool/link -o smoke\n',
                 'test.x': '/tool/compile -o a -p main ./main_test.go\n/tool/link -o $WORK/smoke.test\n'}
        output = '+ ./smoke\n+ test 42 = 42\nPASS go result=42\n'
        self.assertFalse(h['go_witness'](h['summarize_go'](files), output, True))
        files['test.x'] += '$WORK/smoke.test -test.timeout=10m\n'
        self.assertTrue(h['go_witness'](h['summarize_go'](files), output, True))
        self.assertFalse(h['go_witness'](h['summarize_go'](files), output, False))
        files['events'] = files['events'].removesuffix('1 test exit=0\n')
        self.assertFalse(h['go_witness'](h['summarize_go'](files), output, True))

    def test_zero_guest_exit_does_not_clear_block_rejects(self):
        blocks = [dict(Id=2, Rejects=0, Completions=1, writes=0, flush=0),
                  dict(Id=2, Rejects=0, Completions=2, writes=1, flush=1)]
        def ok():
            row = dict(rc=0, machine=183, mode='interp', devices=blocks)
            raw = '[devices] ' + json.dumps(row) + '\n[broker] appContainer=true capabilities=0 jobLimit=1 calls=1 denied=1 exit=0\n'
            return h['device_result'](raw.encode(), 'interp')[1]
        self.assertTrue(ok())
        blocks[1]['Rejects'] = 1
        self.assertFalse(ok())
        self.assertFalse(h['device_result'](b'[devices] {', 'interp')[1])


if __name__ == '__main__':
    unittest.main()
