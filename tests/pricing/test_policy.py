import json, pathlib, shutil, subprocess, tempfile, unittest
ROOT=pathlib.Path(__file__).resolve().parents[2]

class PricingPolicyTests(unittest.TestCase):
 def test_generated_assets_and_four_periods(self):
  with tempfile.TemporaryDirectory() as d:
   root=pathlib.Path(d)
   files=['tools/pricing/refresh.py','tools/pricing/browser.js','website/assets/pricing-policy.json','website/assets/pricing-policy.js']+['website/'+x+'.html' for x in ['pricing','clubs','index','account','terms','support']]
   for name in files:
    dst=root/name;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/name,dst)
   subprocess.run(['python3',str(root/'tools/pricing/refresh.py')],check=True)
   for name in files[3:]:self.assertEqual((root/name).read_bytes(),(ROOT/name).read_bytes(),name+' needs regeneration')
   # One reversible source parameter restores ordinary prices, term discounts and calculator.
   policy=json.loads((root/files[2]).read_text());policy['open_beta']['enabled']=False
   (root/files[2]).write_text(json.dumps(policy))
   subprocess.run(['python3',str(root/'tools/pricing/refresh.py')],check=True)
   pricing=(root/'website/pricing.html').read_text()
   self.assertIn('<strong>399,00 ₽</strong>',pricing)
   self.assertIn('<strong>1\u00a0137,15 ₽</strong>',pricing)
   self.assertIn('data-beta-banner hidden',pricing)
   self.assertIn('pricing-policy.js?v=20261130-beta1-off',pricing)
   self.assertIn('data-beta-cost value="299.0"',(root/'website/clubs.html').read_text())
   policy['open_beta']['enabled']=True;(root/files[2]).write_text(json.dumps(policy))
   subprocess.run(['python3',str(root/'tools/pricing/refresh.py')],check=True)
   for name in files[3:]:self.assertEqual((root/name).read_bytes(),(ROOT/name).read_bytes(),name+' roundtrip changed')

if __name__=='__main__':unittest.main()
