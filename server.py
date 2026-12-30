"""IToMi-Net: local IPv4 inventory and planning. No device reconfiguration."""
from contextlib import contextmanager
import base64, csv, hmac, ipaddress, io, json, os, re, sqlite3, subprocess, threading, time, uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, unquote
import xml.etree.ElementTree as ET
import integrations as integ

ROOT=Path(__file__).parent
DB=Path(os.environ.get('ITOMI_DB', '/data/itomi.db'))
PASSWORD=os.environ.get('ITOMI_PASSWORD','')
USERNAME=os.environ.get('ITOMI_USER','admin')
LOCK=threading.Lock()
RFC1918=[ipaddress.ip_network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
GROUPS=[(0,'Netzwerk','#64748b',0,['Router / Firewall','Netzwerkverwaltung / UniFi','Switches','Access Points']), (1,'Server & Speicher','#3b82f6',0,['Backupserver','Virtuelle Maschinen / LXC','Physische Server / Proxmox','NAS / Netzwerkspeicher']), (2,'Computer & Büro','#14b8a6',1,['Desktop-PCs','Notebooks','Drucker','Scanner']), (3,'Mobilgeräte','#a78bfa',1,['Smartphones','Tablets','Smartwatches']), (4,'Smart Home','#f59e0b',1,['Home Assistant / OpenCCU','Shelly / Schaltaktoren','ESP / Sensoren','Heizung / Gebäudetechnik','Beleuchtung','Sonstige IoT-Geräte']), (5,'Videoüberwachung','#f87171',1,['NVR / Videorekorder / Frigate','Außenkameras','Innenkameras','Türklingeln']), (6,'Unterhaltung & Kinder','#e879f9',1,['Fernseher','Spielkonsolen','Lautsprecher / Streaming','Tonieboxen / Kindergeräte']), (7,'Reserve','#94a3b8',0,[]),(8,'Reserve','#94a3b8',0,[]),(9,'Dynamische Adressen','#84cc16',0,['Standard-DHCP','Gastgeräte','Testgeräte'])]
RULES=[('0.0','opnsense|pfsense|router|fritz.box','opnsense'),('0.1','unifi.controller|unifi.os|unifi.network','ubiquiti'),('0.2','switch|usw-|edgeswitch','ubiquiti'),('0.3','access.point|uap-|u6-|u7-|unifi.ap','ubiquiti'),('1.0','proxmox.backup|pbs-server','proxmox'),('1.2',r'proxmox|\bpve\b','proxmox'),('1.3',r'readynas|synology|truenas|qnap|\bnas\b','synology'),('1.1','nextcloud','nextcloud'),('1.1','vaultwarden','vaultwarden'),('1.1','paperless','paperlessngx'),('1.1','grafana','grafana'),('1.1','mailcow|komodo|erpnext','server'),('4.1','home.assistant|homeassistant|openccu|raspberrymatic|hassio','homeassistant'),('4.2','shelly','shelly'),('4.3','esp32|esp8266|esphome|tasmota','esphome'),('5.1',r'frigate|\bnvr\b','frigate'),('5.4','doorbell|türklingel','reolink'),('3.1','iphone|smartphone|android|pixel|galaxy.s','android'),('3.2','ipad|tablet','tablet'),('3.3','watch','watch'),('2.3','printer|drucker|laserjet|epson','printer'),('2.4','scanner|scansnap','scanner'),('2.2','notebook|laptop|thinkpad|macbook','laptop'),('2.1','desktop|workstation','computer'),('6.1','smart.tv|samsung.tv|webos','tv'),('6.2','playstation|xbox|nintendo','playstation'),('6.3','chromecast|sonos|google.nest','sonos'),('6.4','tonie','music')]
# Logos reflect detected products, not proof of identity.
LOGOS={'opnsense','ubiquiti','proxmox','synology','nextcloud','vaultwarden','paperlessngx','grafana','homeassistant','shelly','esphome','frigate','reolink','android','playstation','sonos','server','tablet','watch','printer','scanner','laptop','computer','tv','music','device'}
def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
@contextmanager
def connect():
    c=sqlite3.connect(DB,timeout=15);c.row_factory=sqlite3.Row;c.execute('PRAGMA foreign_keys=ON')
    try:
        with c: yield c
    finally: c.close()

def init():
    DB.parent.mkdir(parents=True,exist_ok=True)
    with connect() as c:
        c.executescript('''PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS groups(code TEXT PRIMARY KEY,name TEXT NOT NULL,color TEXT NOT NULL,prefix TEXT NOT NULL,parent TEXT);
        CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,name TEXT NOT NULL,ip TEXT DEFAULT '',target TEXT DEFAULT '',mac TEXT DEFAULT '',vendor TEXT DEFAULT '',group_code TEXT DEFAULT '',kind TEXT DEFAULT '',logo TEXT DEFAULT 'device',notes TEXT DEFAULT '',services TEXT DEFAULT '[]',last_seen TEXT DEFAULT '',parent_id TEXT DEFAULT '',created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY,network TEXT,status TEXT,started TEXT,finished TEXT DEFAULT '',found INTEGER DEFAULT 0,detail TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS profiles(id TEXT PRIMARY KEY,network TEXT NOT NULL,minutes INTEGER NOT NULL,enabled INTEGER NOT NULL,last_run REAL DEFAULT 0,services INTEGER DEFAULT 0);
        ''')
        integ.init(c)
        if not c.execute("SELECT 1 FROM meta WHERE key='seeded'").fetchone():
            for n,name,color,start,children in GROUPS:
                c.execute('INSERT INTO groups VALUES(?,?,?,?,?)',(str(n),name,color,f'10.{n}.0.0/16',None))
                for i,label in enumerate(children,start): c.execute('INSERT INTO groups VALUES(?,?,?,?,?)',(f'{n}.{i}',label,color,f'10.{n}.{i}.0/24',str(n)))
            c.execute("INSERT INTO groups VALUES('0.25','DHCP Altbestand','#64748b','10.0.25.0/24','0')")
            c.execute("INSERT INTO meta VALUES('seeded','1')")
        c.execute("UPDATE scans SET status='abgebrochen',finished=?,detail='Anwendung neu gestartet' WHERE status='läuft'",(now(),))

def validate_network(s):
    try: n=ipaddress.ip_network(s,strict=True)
    except ValueError: raise ValueError('Gültiges IPv4-CIDR ohne Hostbits erforderlich.')
    if n.version!=4 or not any(n.subnet_of(p) for p in RFC1918): raise ValueError('Nur private IPv4-Netze (RFC1918).')
    if n.num_addresses>4096: raise ValueError('Maximal 4096 Adressen pro Scan (/20 oder kleiner).')
    return str(n)
def valid_ip(v):
    if not v:return ''
    a=ipaddress.ip_address(v)
    if a.version!=4 or not any(a in n for n in RFC1918):raise ValueError('Nur private IPv4-Adressen.')
    return str(a)
def classify(d,groups):
    text=' '.join((d.get('name',''),d.get('vendor',''),' '.join(str(s.get('product',''))+' '+str(s.get('name','')) for s in d.get('services',[])))).lower()
    known={g['code'] for g in groups}
    for code,pattern,logo in RULES:
        if re.search(pattern,text) and code in known:return {'group':code,'logo':logo,'reason':'Namens- oder Dienstmerkmal: '+pattern.replace('|',', ')}
    return {'group':'','logo':'device','reason':'Keine eindeutige Erkennung; manuell zuordnen.'}
def snapshot():
    with connect() as c:
        gs=[dict(r) for r in c.execute('SELECT * FROM groups')];gs.sort(key=lambda g:tuple(int(x) for x in g['code'].split('.')))
        ds=[dict(r) for r in c.execute('SELECT * FROM devices ORDER BY name COLLATE NOCASE')]
        scans=[dict(r) for r in c.execute('SELECT * FROM scans ORDER BY started DESC,rowid DESC LIMIT 50')]
        ps=[dict(r) for r in c.execute('SELECT * FROM profiles ORDER BY network')]
        sources=integ.public_sources(c)
        integ.enrich(c,ds,sources)
    occupied={d[k] for d in ds for k in ('ip','target') if d[k]};bycode={g['code']:g for g in gs}
    for d in ds:
        d['services']=json.loads(d['services']);d['suggestion']=classify(d,gs)
        d['actual_group']=''
        if d['ip']:
            matches=[g for g in gs if ipaddress.ip_address(d['ip']) in ipaddress.ip_network(g['prefix'])]
            if matches:d['actual_group']=max(matches,key=lambda g:ipaddress.ip_network(g['prefix']).prefixlen)['code']
        d['conflict']=any(other['id']!=d['id'] and (set(filter(None,(d['ip'],d['target']))) & set(filter(None,(other['ip'],other['target'])))) for other in ds)
        code=d['group_code'] or d['suggestion']['group']; d['suggestion']['ip']=''
        if code in bycode and bycode[code]['parent'] is not None:
            n=ipaddress.ip_network(bycode[code]['prefix']);d['suggestion']['ip']=next((str(a) for a in n.hosts() if str(a) not in occupied),'')
        if d['last_seen']:
            age=(datetime.now(timezone.utc)-datetime.fromisoformat(d['last_seen'])).total_seconds();d['status']='gesehen' if 0<=age<(900 if d['sources'] else 3600) else 'älterer Fund'
        else:d['status']='nicht gescannt'
        if d['sources'] and all(s['source_state']!='verbunden' for s in d['sources']):d['status']='quelle nicht verfügbar'
    return {'groups':gs,'devices':ds,'scans':scans,'profiles':ps,'integrations':sources}
def save_device(data,id=None):
    with connect() as c:
        old=c.execute('SELECT * FROM devices WHERE id=?',(id,)).fetchone() if id else None
        if id and not old:raise ValueError('Gerät nicht gefunden.')
        v=dict(old) if old else {'id':str(uuid.uuid4()),'name':'','ip':'','target':'','mac':'','vendor':'','group_code':'','kind':'','logo':'device','notes':'','services':'[]','last_seen':'','parent_id':'','created':now()}
        for k in ('name','ip','target','mac','vendor','group_code','kind','logo','notes','parent_id'):
            if k in data:v[k]=str(data[k]).strip()[:2000]
        if not v['name']:raise ValueError('Gerätename fehlt.')
        v['ip']=valid_ip(v['ip']);v['target']=valid_ip(v['target'])
        if v['group_code'] and not c.execute('SELECT 1 FROM groups WHERE code=?',(v['group_code'],)).fetchone():raise ValueError('Gruppe existiert nicht.')
        if v['logo'] not in LOGOS:v['logo']='device'
        parent=v['parent_id'];seen={v['id']}
        while parent:
            if parent in seen:raise ValueError('Zyklische Verbindung nicht erlaubt.')
            seen.add(parent);p=c.execute('SELECT parent_id FROM devices WHERE id=?',(parent,)).fetchone()
            if not p:raise ValueError('Übergeordnetes Gerät fehlt.')
            parent=p['parent_id']
        c.execute('INSERT OR REPLACE INTO devices VALUES('+','.join(':'+k for k in ('id','name','ip','target','mac','vendor','group_code','kind','logo','notes','services','last_seen','parent_id','created'))+')',v)
        return v['id']
def parse_nmap(xml):
    out=[]
    for h in ET.fromstring(xml).findall('host'):
        state=h.find('status');a=h.find("address[@addrtype='ipv4']")
        if state is None or state.get('state')!='up' or a is None:continue
        mac=h.find("address[@addrtype='mac']");hn=h.find('hostnames/hostname');services=[]
        for port in h.findall('ports/port'):
            st=port.find('state');s=port.find('service')
            if st is not None and st.get('state')=='open':services.append({'port':int(port.get('portid')),'protocol':port.get('protocol','tcp'),'name':s.get('name','') if s is not None else '', 'product':s.get('product','') if s is not None else ''})
        out.append({'ip':a.get('addr'),'mac':mac.get('addr','').lower() if mac is not None else '', 'vendor':mac.get('vendor','') if mac is not None else '', 'name':hn.get('name','') if hn is not None else '', 'services':services})
    return out

def ingest(hosts):
    with connect() as c:
        gs=[dict(r) for r in c.execute('SELECT * FROM groups')]
        for h in hosts:
            if h['mac']:old=c.execute('SELECT * FROM devices WHERE lower(mac)=? LIMIT 1',(h['mac'].lower(),)).fetchone()
            else:old=None
            if not old:old=c.execute("SELECT * FROM devices WHERE ip=? AND (mac='' OR ?='' OR lower(mac)=?) LIMIT 1",(h['ip'],h['mac'],h['mac'].lower())).fetchone()
            if old:
                c.execute('UPDATE devices SET ip=?,mac=?,vendor=?,last_seen=?,services=? WHERE id=?',(h['ip'],h['mac'] or old['mac'],h['vendor'] or old['vendor'],now(),json.dumps(h['services']) if h['services'] else old['services'],old['id']))
            else:
                sug=classify(h,gs);c.execute('INSERT INTO devices(id,name,ip,mac,vendor,logo,services,last_seen,created) VALUES(?,?,?,?,?,?,?,?,?)',(str(uuid.uuid4()),h['name'] or h['ip'],h['ip'],h['mac'],h['vendor'],sug['logo'],json.dumps(h['services']),now(),now()))
def run_nmap(args,timeout):
    p=subprocess.run(['nmap','-oX','-',*args],capture_output=True,text=True,timeout=timeout,check=True)
    return parse_nmap(p.stdout)
def scan_job(id,network,services):
    try:
        hosts=run_nmap(['-sn',network],240)
        ingest(hosts)
        note='Hosterkennung abgeschlossen.'
        if services and hosts:
            try:
                for i in range(0,len(hosts),32):
                    # No aggressive scripts or credential attempts.
                    result=run_nmap(['-sT','-sV','--version-light','-T3','-p','22,53,80,139,443,445,554,631,1883,2049,3000,5000,5357,8006,8080,8123,8443,8554,8971,9100,11443',*[h['ip'] for h in hosts[i:i+32]]],240)
                    ingest(result)
                note+=' Dienstprüfung abgeschlossen.'
            except Exception as e:note+=' Dienstprüfung unvollständig: '+str(e)[:250]
        with connect() as c:c.execute("UPDATE scans SET status='fertig',finished=?,found=?,detail=? WHERE id=?",(now(),len(hosts),note,id))
    except Exception as e:
        with connect() as c:c.execute("UPDATE scans SET status='Fehler',finished=?,detail=? WHERE id=?",(now(),str(e)[:500],id))
    finally:LOCK.release()
def start_scan(network,services=False):
    n=validate_network(network)
    if not LOCK.acquire(blocking=False):raise ValueError('Ein Scan läuft bereits.')
    id=str(uuid.uuid4())
    try:
        with connect() as c:c.execute('INSERT INTO scans(id,network,status,started) VALUES(?,?,?,?)',(id,n,'läuft',now()))
        threading.Thread(target=scan_job,args=(id,n,services),daemon=True).start()
    except BaseException:LOCK.release();raise
    return id
def scheduler():
    while True:
        time.sleep(20)
        try:
            with connect() as c:ps=c.execute('SELECT * FROM profiles WHERE enabled=1').fetchall()
            for p in ps:
                if time.time()-p['last_run']>=p['minutes']*60 and not LOCK.locked():
                    start_scan(p['network'],bool(p['services']))
                    with connect() as c:c.execute('UPDATE profiles SET last_run=? WHERE id=?',(time.time(),p['id']))
        except Exception as e:print('Scheduler:',e,flush=True)
def test_integration(data):
    cfg=integ.config(data);key,secret=integ.credentials(data)
    result=integ.collect(cfg,key,secret)
    with connect() as c: summary=integ.preview(c,result['devices'],str(data.get('id','')))
    return cfg,key,secret,result,summary


def sync_integration(ident):
    with integ.SYNC_LOCK:
        with connect() as c:
            row=c.execute('SELECT * FROM integrations WHERE id=?',(ident,)).fetchone()
        if not row:raise ValueError('Integration nicht gefunden.')
        cfg=json.loads(row['config'])
        try:
            key,secret=integ.read_secret(DB,ident);result=integ.collect(cfg,key,secret)
        except Exception as exc:
            result={'ok':False,'firmware':'','plugin_version':'','checks':[{'name':'connection','ok':False,'message':integ.safe_error(exc),'permission':''}],'total':0,'skipped':0,'devices':[]}
        with connect() as c:
            counts=integ.ingest(c,ident,result['devices'],classify,now) if result['ok'] else None
            integ.record(c,ident,result,counts)
        return {'ok':result['ok'],'checks':result['checks'],'counts':counts}


def integration_action(path,method,data):
    if method=='POST' and path=='/api/integrations/probe':
        try:return integ.probe(integ.config(data))
        except Exception as exc:return {'reachable':False,'trusted':False,'message':integ.safe_error(exc)}
    if method=='POST' and path in ('/api/integrations/test','/api/integrations/save'):
        cfg,key,secret,result,summary=test_integration(data)
        response={k:v for k,v in result.items() if k!='devices'}
        response['preview']=summary;response['sample']=result['devices'][:8]
        if path.endswith('/test') or not result['ok']:return response
        if data.get('readonly_confirmed') is not True:raise ValueError('Bitte den Schreibschutz des API-Benutzers bestätigen.')
        ident=str(data.get('id') or uuid.uuid4());integ.secret_path(DB,ident)
        with integ.SYNC_LOCK:
            secret_file=integ.secret_path(DB,ident);previous_secret=None;secret_written=False
            try:
                with connect() as c:
                    existing=c.execute('SELECT config FROM integrations WHERE id=?',(ident,)).fetchone()
                    if existing:
                        old=json.loads(existing['config'])
                        if (old['host'],old['port'])!=(cfg['host'],cfg['port']):raise ValueError('Für eine andere Firewall bitte eine neue Integration erstellen.')
                        if secret_file.exists():previous_secret=integ.read_secret(DB,ident)
                    elif data.get('id'):raise ValueError('Integration nicht gefunden.')
                    # Credentials are written only after successful validation and explicit save.
                    c.execute("INSERT INTO integrations(id,kind,config) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET config=excluded.config",(ident,'opnsense',json.dumps(cfg)))
                    counts=integ.ingest(c,ident,result['devices'],classify,now);integ.record(c,ident,result,counts)
                    integ.write_secret(DB,ident,key,secret);secret_written=True
            except BaseException:
                if secret_written:
                    if previous_secret:integ.write_secret(DB,ident,*previous_secret)
                    else:secret_file.unlink(missing_ok=True)
                raise
        response.update(id=ident,counts=counts);return response
    m=re.fullmatch(r'/api/integrations/([0-9a-f-]{36})(/sync)?',path)
    if m:
        ident=m.group(1)
        if method=='POST' and m.group(2):return sync_integration(ident)
        if method=='DELETE' and not m.group(2):
            with integ.SYNC_LOCK:
                with connect() as c:
                    if not c.execute('DELETE FROM integrations WHERE id=?',(ident,)).rowcount:raise ValueError('Integration nicht gefunden.')
                integ.secret_path(DB,ident).unlink(missing_ok=True)
            return {'ok':True}
    raise ValueError('Unbekannte Integrationsaktion.')


def integration_scheduler():
    while True:
        time.sleep(5)
        try:
            with connect() as c: sources=integ.public_sources(c)
            for source in sources:
                last=source['last_attempt']
                if not last or time.time()-datetime.fromisoformat(last).timestamp()>=source['config']['interval']:
                    sync_integration(source['id'])
        except Exception:
            # Never log connection credentials or raw remote responses.
            print('Integrations-Scheduler: Synchronisierung fehlgeschlagen.',flush=True)

class Handler(BaseHTTPRequestHandler):
    def respond(self,obj,status=200):self.send_bytes(json.dumps(obj,ensure_ascii=False).encode(),status,'application/json; charset=utf-8')
    def send_bytes(self,b,status,typ):
        self.send_response(status);self.send_header('Content-Type',typ);self.send_header('Content-Length',str(len(b)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');self.send_header('Content-Security-Policy',"default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; script-src 'self'; frame-ancestors 'none'");self.end_headers();self.wfile.write(b)
    def auth(self):
        expected='Basic '+base64.b64encode(f'{USERNAME}:{PASSWORD}'.encode()).decode()
        if hmac.compare_digest(self.headers.get('Authorization',''),expected):return True
        self.send_response(401);self.send_header('WWW-Authenticate','Basic realm="IToMi-Net", charset="UTF-8"');self.send_header('Content-Length','0');self.end_headers();return False
    def body(self):
        if self.headers.get('X-IToMi-Request')!='1' or self.headers.get('Content-Type','').split(';')[0]!='application/json':raise ValueError('JSON und Request-Header erforderlich.')
        n=int(self.headers.get('Content-Length','0'))
        if not 0<=n<=1000000:raise ValueError('Anfrage zu groß.')
        return json.loads(self.rfile.read(n) or b'{}')
    def do_GET(self):
        if not self.auth():return
        p=urlparse(self.path).path
        if p=='/api/state':return self.respond(snapshot())
        if p=='/api/integrations':
            with connect() as c:return self.respond(integ.public_sources(c))
        if p=='/api/export':return self.respond(snapshot())
        if p=='/api/export.csv':
            s=io.StringIO();w=csv.writer(s);keys=['name','ip','target','mac','vendor','group_code','kind','notes'];w.writerow(keys)
            for d in snapshot()['devices']:w.writerow([("'"+str(d[k])) if str(d[k]).startswith(('=','+','-','@','\t','\r')) else d[k] for k in keys])
            return self.send_bytes(s.getvalue().encode('utf-8-sig'),200,'text/csv; charset=utf-8')
        static={'/':'index.html','/app.js':'app.js','/integrations.js':'integrations.js','/style.css':'style.css'}
        if p in static: f=ROOT/'static'/static[p];typ={'html':'text/html','js':'application/javascript','css':'text/css'}[f.suffix[1:]]
        elif re.fullmatch(r'/logos/[a-z0-9]+\.svg',p):f=ROOT/'static'/p.lstrip('/');typ='image/svg+xml'
        else:return self.respond({'error':'Nicht gefunden'},404)
        if not f.is_file():return self.respond({'error':'Nicht gefunden'},404)
        self.send_bytes(f.read_bytes(),200,typ+'; charset=utf-8')
    def do_POST(self):self.mutate('POST')
    def do_PUT(self):self.mutate('PUT')
    def do_DELETE(self):self.mutate('DELETE')
    def mutate(self,method):
        if not self.auth():return
        try:
            p=urlparse(self.path).path;b=self.body();parts=p.strip('/').split('/')
            if p.startswith('/api/integrations'):
                return self.respond(integration_action(p,method,b))
            if p=='/api/devices' and method=='POST':return self.respond({'id':save_device(b)},201)
            if len(parts)==3 and parts[:2]==['api','devices']:
                id=parts[2]
                if method=='PUT':return self.respond({'id':save_device(b,id)})
                if method=='DELETE':
                    with connect() as c:c.execute("UPDATE devices SET parent_id='' WHERE parent_id=?",(id,));c.execute('DELETE FROM devices WHERE id=?',(id,));c.execute('DELETE FROM integration_devices WHERE device_id=?',(id,));c.execute('DELETE FROM integration_addresses WHERE device_id=?',(id,))
                    return self.respond({'ok':True})
            if p=='/api/scan' and method=='POST':return self.respond({'id':start_scan(b['network'],bool(b.get('services')))},202)
            if p=='/api/groups' and method=='POST':
                code=str(b['code']);name=str(b['name']).strip()[:120];color=str(b.get('color','#64748b'))
                if not re.fullmatch(r'(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2}))?',code) or any(int(x)>255 for x in code.split('.')) or not name or not re.fullmatch(r'#[0-9a-fA-F]{6}',color):raise ValueError('Ungültige Gruppe.')
                parent=code.split('.')[0] if '.' in code else None;prefix=f'10.{code}.0/24' if parent else f'10.{code}.0.0/16'
                with connect() as c:
                    if parent and not c.execute('SELECT 1 FROM groups WHERE code=?',(parent,)).fetchone():raise ValueError('Hauptgruppe zuerst anlegen.')
                    c.execute('INSERT INTO groups VALUES(?,?,?,?,?) ON CONFLICT(code) DO UPDATE SET name=excluded.name,color=excluded.color',(code,name,color,prefix,parent))
                return self.respond({'ok':True})
            if p=='/api/profiles' and method=='POST':
                n=validate_network(b['network']);mins=int(b['minutes'])
                if not 5<=mins<=10080:raise ValueError('Intervall 5–10080 Minuten.')
                with connect() as c:c.execute('INSERT INTO profiles VALUES(?,?,?,?,?,?)',(str(uuid.uuid4()),n,mins,int(bool(b.get('enabled',True))),time.time(),int(bool(b.get('services')))))
                return self.respond({'ok':True})
            if len(parts)==3 and parts[:2]==['api','profiles'] and method=='DELETE':
                with connect() as c:c.execute('DELETE FROM profiles WHERE id=?',(parts[2],))
                return self.respond({'ok':True})
            if p=='/api/import' and method=='POST':
                rows=b['devices'];count=0
                if not isinstance(rows,list) or len(rows)>1000:raise ValueError('Maximal 1000 Geräte.')
                errors=[]
                for i,row in enumerate(rows):
                    try:save_device({**row,'parent_id':''});count+=1
                    except Exception as e:errors.append(f'Zeile {i+1}: {e}')
                return self.respond({'imported':count,'errors':errors})
            return self.respond({'error':'Nicht gefunden'},404)
        except (ValueError,KeyError,TypeError,sqlite3.IntegrityError) as e:return self.respond({'error':str(e)},400)
        except Exception as e:print(e,flush=True);return self.respond({'error':'Interner Fehler'},500)
if __name__=='__main__':
    if not PASSWORD or len(PASSWORD)<12:raise SystemExit('ITOMI_PASSWORD muss mindestens 12 Zeichen enthalten.')
    init();threading.Thread(target=scheduler,daemon=True).start();threading.Thread(target=integration_scheduler,daemon=True).start()
    address=(os.environ.get('ITOMI_BIND','127.0.0.1'),int(os.environ.get('ITOMI_PORT','8787')))
    httpd=ThreadingHTTPServer(address,Handler);print(f'IToMi-Net 0.2.0 · HTTP {address[0]}:{address[1]} · SQLite bereit',flush=True);httpd.serve_forever()
