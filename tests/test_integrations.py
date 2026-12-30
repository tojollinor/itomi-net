import json, os, sys, tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import server, integrations as i

MAC='aa:bb:cc:dd:ee:01'
def row(ip='10.0.25.42',name='Toniebox',seen=None,mac=MAC):
    return {'mac':mac,'ip':ip,'hostname':name,'last_seen_at':seen or int(time.time())-10,'status':'online','vlan':'VLAN10','vendor':'Test'}
def collect_data(path):
    return {i.SYSTEM:{'versions':['OPNsense 26.7.1-amd64','FreeBSD 15']},i.PLUGIN:{'version':'2.4.25'},i.DEVICES:{'rows':[row()],'total':1},i.INTERFACES:{'VLAN10':'LAN'},i.HOSTS:{'rows':[{'hwaddr':MAC,'ip':'10.6.4.1','host':'tonie-kinder'}],'total':1},i.LEASES:{'rows':[{'hwaddr':MAC,'address':'10.0.25.42','hostname':'Toniebox'}],'total':1}}[path]
class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();server.DB=Path(self.temp.name)/'test.db';server.init()
        self.data={'host':'10.0.0.1','port':443,'dhcp':True,'key':'test-key','secret':'test-secret','readonly_confirmed':True}
    def tearDown(self):self.temp.cleanup()
    def test_config(self):
        self.assertEqual(i.config(self.data)['interval'],30)
        for host in ('http://10.0.0.1','10.0.0.1/api','user@host',''):
            with self.assertRaises(ValueError):i.config({'host':host})
        for addr in ('127.0.0.1','169.254.169.254','8.8.8.8'):
            with self.assertRaises(ValueError):i.resolve_private(addr,443)
        self.assertEqual(i.resolve_private('10.0.0.1',443),'10.0.0.1')
    def test_firmware_and_mapping(self):
        result=i.normalize([row(),row(mac='00:00:00:00:00:00'),row(ip='fe80::1')],{'VLAN10':'LAN'},[{'hwaddr':MAC,'host':'Dnsmasq','ip':'10.6.4.1'}],[{'hwaddr':MAC,'address':'10.0.25.42','hostname':'Lease'}])
        self.assertEqual(result[1],2);d=result[0][0];self.assertEqual(d['name'],'Dnsmasq');self.assertEqual(d['interface_name'],'LAN');self.assertEqual(d['reserved'],['10.6.4.1']);self.assertEqual(d['dhcp_type'],'reserviert')
        self.assertEqual(i.firmware(collect_data(i.SYSTEM)),'26.7.1-amd64')
    def test_required_permissions(self):
        with patch.object(i,'request',side_effect=lambda cfg,path,key,secret:(403,None) if path==i.DEVICES else (200,collect_data(path))):
            result=server.integration_action('/api/integrations/test','POST',self.data)
            self.assertFalse(result['ok']);self.assertEqual(next(x for x in result['checks'] if not x['ok'])['permission'],'Services: Device Monitor (read only)')
            self.assertEqual(server.snapshot()['integrations'],[])
    def test_save_sync_name_history_and_secret(self):
        with patch.object(i,'request',side_effect=lambda cfg,path,key,secret:(200,collect_data(path))):
            r=server.integration_action('/api/integrations/test','POST',self.data);self.assertEqual(r['preview']['new'],1);self.assertFalse(list(Path(self.temp.name).glob('.opnsense-*')))
            r=server.integration_action('/api/integrations/save','POST',self.data)
        self.assertTrue(r['ok']);ident=r['id'];d=server.snapshot()['devices'][0];did=d['id'];self.assertEqual(d['name'],'tonie-kinder');self.assertEqual(d['ip'],'10.0.25.42')
        self.assertEqual(i.secret_path(server.DB,ident).stat().st_mode & 0o777,0o600)
        self.assertNotIn('test-secret',json.dumps(server.snapshot()))
        server.save_device({'group_code':'6.4','target':'10.6.4.1','notes':'manuell'},did)
        def changed(path):
            if path==i.DEVICES:return {'rows':[row(ip='10.6.4.1',seen=int(time.time()))],'total':1}
            if path==i.HOSTS:return {'rows':[{'hwaddr':MAC,'host':'neuer-name','ip':'10.6.4.1'}],'total':1}
            return collect_data(path)
        with patch.object(i,'request',side_effect=lambda cfg,path,key,secret:(200,changed(path))):self.assertTrue(server.sync_integration(ident)['ok'])
        ds=server.snapshot()['devices'];self.assertEqual(len(ds),1);d=ds[0];self.assertEqual(d['id'],did);self.assertEqual(d['ip'],'10.6.4.1');self.assertEqual(d['name'],'neuer-name');self.assertEqual(d['notes'],'manuell');self.assertEqual(d['group_code'],'6.4');self.assertEqual(len(d['address_history']),2)
        server.save_device({'name':'Manuell'},did)
        with patch.object(i,'request',side_effect=lambda cfg,path,key,secret:(200,changed(path))):server.sync_integration(ident)
        self.assertEqual(server.snapshot()['devices'][0]['name'],'Manuell')
        with patch.object(i,'request',side_effect=lambda cfg,path,key,secret:(403,None)):self.assertFalse(server.sync_integration(ident)['ok'])
        d=server.snapshot()['devices'][0];self.assertEqual(d['ip'],'10.6.4.1');self.assertEqual(d['sources'][0]['source_state'],'Fehler')
        server.integration_action('/api/integrations/'+ident,'DELETE',{});self.assertFalse(i.secret_path(server.DB,ident).exists());self.assertEqual(len(server.snapshot()['devices']),1)
    def test_existing_mac_and_ambiguous(self):
        a=server.save_device({'name':'Manuell','mac':MAC,'ip':'10.0.25.42','notes':'keep'})
        data=i.normalize([row()],{})[0]
        with server.connect() as c:
            self.assertEqual(i.preview(c,data)['existing'],1);i.ingest(c,'source',data,server.classify,server.now)
        self.assertEqual(len(server.snapshot()['devices']),1);self.assertEqual(server.snapshot()['devices'][0]['id'],a)
        server.save_device({'name':'zweiter','mac':MAC,'ip':'10.0.25.43'})
        with server.connect() as c:self.assertEqual(i.preview(c,data,'another')['ambiguous'],1);self.assertEqual(i.ingest(c,'another',data,server.classify,server.now)['ambiguous'],1)
    def test_https_pin_and_auth_transport(self):
        import ssl, subprocess, threading, base64, hashlib, shutil
        from http.server import BaseHTTPRequestHandler, HTTPServer
        if not shutil.which('openssl'):self.skipTest('openssl not installed')
        pem=Path(self.temp.name)/'cert.pem';key=Path(self.temp.name)/'tls-key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=test.local','-keyout',str(key),'-out',str(pem)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        seen=[]
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append((self.headers.get('Authorization'),self.path,self.rfile.read(int(self.headers['Content-Length'])).decode()))
                self.send_response(200);self.send_header('Content-Type','application/json');self.end_headers();self.wfile.write(b'{"rows":[],"total":0}')
            def log_message(self,*args):pass
        class LocalServer(HTTPServer):
            def handle_error(self,request,address):
                # Deliberate disconnect during a rejected TLS fingerprint.
                pass
        httpd=LocalServer(('127.0.0.1',0),Handler);ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(pem,key);httpd.socket=ctx.wrap_socket(httpd.socket,server_side=True)
        thread=threading.Thread(target=httpd.serve_forever,daemon=True);thread.start()
        try:
            pin=hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.read_text())).hexdigest();cfg=i.config({'host':'10.0.0.1','port':httpd.server_port,'pin':pin})
            with patch.object(i,'resolve_private',return_value='127.0.0.1'):
                with self.assertRaises(ValueError):i.request({**cfg,'pin':'a'*64},i.DEVICES,'key','secret')
                self.assertEqual(seen,[])
                self.assertEqual(i.request(cfg,i.DEVICES,'key','secret'),(200,{'rows':[],'total':0}))
            self.assertEqual(seen[0][0],'Basic '+base64.b64encode(b'key:secret').decode());self.assertEqual(seen[0][1],i.DEVICES);self.assertIn('rowCount=-1',seen[0][2])
        finally:httpd.shutdown();httpd.server_close();thread.join()

    def test_partial_response_and_readonly(self):
        with self.assertRaises(ValueError):i.rows({'rows':[],'total':2})
        with patch.object(i,'request',side_effect=lambda cfg,path,key,secret:(200,collect_data(path))):
            with self.assertRaises(ValueError):server.integration_action('/api/integrations/save','POST',{**self.data,'readonly_confirmed':False})
        self.assertEqual(server.snapshot()['integrations'],[])
if __name__=='__main__':unittest.main()
