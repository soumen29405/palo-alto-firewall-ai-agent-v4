import unittest
from agent import analyze
BASE=dict(device='fw',vsys='vsys1',rulebase='local',disabled='no',from_zone='trust',to_zone='untrust',source='any',destination='web',application='web',service='application-default',action='allow',advanced_match='none',hits='10',observation_days='90',counter_reset='no')
def row(name,**kw): return dict(BASE,name=name,**kw)
def kinds(rows): return [x['kind'] for x in analyze(rows)]
class Tests(unittest.TestCase):
 def test_duplicate(self): self.assertIn('duplicate_candidate',kinds([row('a'),row('b')]))
 def test_shadow(self): self.assertIn('shadow_candidate',kinds([row('a'),row('b',source='host')]))
 def test_reverse_not_shadow(self): self.assertNotIn('shadow_candidate',kinds([row('a',source='host'),row('b')]))
 def test_scope(self): self.assertNotIn('shadow_candidate',kinds([row('a'),row('b',device='other')]))
 def test_disabled(self): self.assertNotIn('shadow_candidate',kinds([row('a',disabled='yes'),row('b')]))
 def test_zero(self): self.assertIn('zero_hit_candidate',kinds([row('a',hits='0')]))
 def test_missing_usage(self): self.assertIn('usage_unknown',kinds([row('a',hits='')]))
 def test_reset(self): self.assertNotIn('zero_hit_candidate',kinds([row('a',hits='0',counter_reset='yes')]))
 def test_deny_not_unused(self): self.assertNotIn('zero_hit_candidate',kinds([row('a',action='deny',hits='0')]))
 def test_advanced(self): self.assertIn('unsupported_match',kinds([row('a',advanced_match='unknown')]))
if __name__=='__main__': unittest.main()
