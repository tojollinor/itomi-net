import os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import server
class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();server.DB=Path(self.temp.name)/'test.db';server.init()
    def tearDown(self):self.temp.cleanup()
    def test_scope(self):
        self.assertEqual(server.validate_network('10.0.25.0/24'),'10.0.25.0/24')
        for n in ('10.0.0.0/8','8.8.8.0/24','10.0.25.1/24','::/0'):
            with self.assertRaises(ValueError):server.validate_network(n)
    def test_plan_and_suggestion(self):
        server.save_device({'name':'Home Assistant','ip':'10.1.2.1','target':'10.4.1.1','group_code':'4.1'})
        server.save_device({'name':'OpenCCU','ip':'10.0.25.5'})
        d=next(x for x in server.snapshot()['devices'] if x['name']=='OpenCCU')
        self.assertEqual(d['actual_group'],'0.25');self.assertEqual(d['suggestion']['group'],'4.1');self.assertEqual(d['suggestion']['ip'],'10.4.1.2')
    def test_xml_and_ingest(self):
        xml='''<nmaprun><host><status state="up"/><address addr="10.0.25.9" addrtype="ipv4"/><address addr="AB:CD:EF:00:00:01" addrtype="mac" vendor="Shelly"/><hostnames><hostname name="shelly-test"/></hostnames><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Shelly"/></port></ports></host></nmaprun>'''
        h=server.parse_nmap(xml);self.assertEqual(h[0]['services'][0]['port'],80);server.ingest(h);server.ingest(h);d=server.snapshot()['devices'];self.assertEqual(len(d),1);self.assertEqual(d[0]['suggestion']['group'],'4.2');self.assertEqual(d[0]['status'],'gesehen')
    def test_conflict_and_cycle(self):
        a=server.save_device({'name':'A','ip':'10.1.1.1'});b=server.save_device({'name':'B','target':'10.1.1.1','parent_id':a});self.assertTrue(next(x for x in server.snapshot()['devices'] if x['id']==b)['conflict'])
        with self.assertRaises(ValueError):server.save_device({'parent_id':b},a)
    def test_scan_failure(self):
        from unittest.mock import patch
        with patch.object(server,'run_nmap',side_effect=RuntimeError('test error')):
            import time
            server.start_scan('10.0.25.0/24')
            for _ in range(100):
                if not server.LOCK.locked():break
                time.sleep(.01)
            self.assertEqual(server.snapshot()['scans'][0]['status'],'Fehler')
if __name__=='__main__':unittest.main()
