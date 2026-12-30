"""Read-only OPNsense / Device Monitor connector. No remote mutations."""
import base64, hashlib, http.client, ipaddress, json, os, re, socket, ssl, threading, time, uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

PRIVATE = tuple(ipaddress.ip_network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
SYSTEM = '/api/diagnostics/system/system_information'
PLUGIN = '/api/devicemonitor/config/getversion'
DEVICES = '/api/devicemonitor/devices/search'
INTERFACES = '/api/devicemonitor/config/getinterfaces'
HOSTS = '/api/dnsmasq/settings/search_host'
LEASES = '/api/dnsmasq/leases/search'
ALLOWED = {SYSTEM, PLUGIN, DEVICES, INTERFACES, HOSTS, LEASES}
GRID = {DEVICES, HOSTS, LEASES}
PERMISSIONS = {'system':'Lobby: Dashboard','plugin':'Services: Device Monitor (read only)','devices':'Services: Device Monitor (read only)','interfaces':'Services: Device Monitor (read only)','hosts':'Services: Dnsmasq DNS/DHCP: Settings','leases':'Services: Dnsmasq DNS/DHCP: Settings'}
SYNC_LOCK = threading.RLock()


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def config(data):
    host = str(data.get('host','')).strip().lower().rstrip('.')
    if not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?',host) or '..' in host:
        raise ValueError('IP-Adresse oder DNS-Hostname ohne URL/Pfad eingeben.')
    port = int(data.get('port',443))
    if not 1 <= port <= 65535: raise ValueError('Ungültiger HTTPS-Port.')
    pin = str(data.get('pin','')).lower().replace(':','')
    if pin and not re.fullmatch(r'[a-f0-9]{64}',pin): raise ValueError('Ungültiger Zertifikat-Fingerabdruck.')
    interval = int(data.get('interval',30))
    if not 15 <= interval <= 3600: raise ValueError('Intervall: 15–3600 Sekunden.')
    version = str(data.get('version','')).strip()[:40]
    if version and not re.fullmatch(r'[0-9][a-zA-Z0-9._-]{0,39}',version): raise ValueError('Ungültige Firmware-Version.')
    return dict(host=host,port=port,pin=pin,interval=interval,dhcp=data.get('dhcp') is True,version=version)


def resolve_private(host, port):
    addresses = sorted({row[4][0] for row in socket.getaddrinfo(host,port,socket.AF_INET,socket.SOCK_STREAM)})
    if not addresses or any(not any(ipaddress.ip_address(a) in n for n in PRIVATE) for a in addresses):
        raise ValueError('Nur private IPv4-Ziele (RFC1918) sind erlaubt.')
    return addresses[0]


def tls_socket(cfg, inspect=False):
    ip = resolve_private(cfg['host'],cfg['port'])
    context = ssl.create_default_context() if not (inspect or cfg['pin']) else ssl._create_unverified_context()
    raw = socket.create_connection((ip,cfg['port']), timeout=6)
    try:
        sock = context.wrap_socket(raw,server_hostname=cfg['host'])
        fp = hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()
        if cfg['pin'] and not inspect and fp != cfg['pin']:
            sock.close(); raise ValueError('TLS-Zertifikat geändert. Integration erneut prüfen.')
        return sock,fp
    except BaseException:
        raw.close(); raise


def request(cfg, path, key='', secret=''):
    if path not in ALLOWED: raise ValueError('Nicht erlaubter API-Pfad.')
    # The resolved address is checked before connecting; redirects are never followed.
    sock,_ = tls_socket(cfg)
    conn = http.client.HTTPSConnection(cfg['host'],cfg['port'],timeout=8)
    conn.sock = sock
    headers = {'Accept':'application/json','Connection':'close','User-Agent':'IToMi-Net/0.2.0'}
    if key: headers['Authorization']='Basic '+base64.b64encode((key+':'+secret).encode()).decode()
    body = None
    if path in GRID:
        headers['Content-Type']='application/x-www-form-urlencoded'
        body=urlencode({'rowCount':-1,'current':1,'searchPhrase':''})
    try:
        conn.request('POST' if path in GRID else 'GET',path,body=body,headers=headers)
        response=conn.getresponse()
        if response.status != 200: return response.status,None
        data=response.read(12*1024*1024+1)
        if len(data)>12*1024*1024: raise ValueError('API-Antwort zu groß.')
        try: return 200,json.loads(data)
        except (ValueError,UnicodeError): return 200,None
    finally: conn.close()


def firmware(data):
    if not isinstance(data,dict): return ''
    v=data.get('versions',[])
    if not isinstance(v,list): return ''
    for item in v:
        m=re.search(r'OPNsense(?:\s+Business\s+Edition)?\s+([0-9][\w.-]*)',str(item),re.I)
        if m:return m.group(1)[:40]
    return ''


def safe_error(exc):
    if isinstance(exc,ssl.SSLCertVerificationError):return 'TLS-Zertifikat nicht vertrauenswürdig.'
    if isinstance(exc,ValueError):return str(exc)[:240]
    if isinstance(exc,(socket.timeout,TimeoutError)):return 'Zeitüberschreitung beim API-Zugriff.'
    if isinstance(exc,(OSError,http.client.HTTPException)):return 'Verbindung zur OPNsense fehlgeschlagen.'
    return 'API-Abfrage fehlgeschlagen.'


def probe(cfg):
    try:
        sock,fp=tls_socket(cfg);sock.close()
    except ssl.SSLCertVerificationError:
        sock,fp=tls_socket(cfg,inspect=True);sock.close()
        return {'reachable':True,'trusted':False,'fingerprint':fp,'version':'','message':'Selbstsigniertes oder nicht vertrauenswürdiges Zertifikat. Fingerabdruck unabhängig vergleichen und bestätigen.'}
    status,data=request(cfg,SYSTEM)
    v=firmware(data)
    return {'reachable':True,'trusted':True,'fingerprint':fp,'version':v,'message':'Firmware erkannt.' if v else f'Firmware ohne API-Zugang nicht ermittelbar (HTTP {status}). Nach Anmeldung erneut prüfen.'}


def rows(data):
    if not isinstance(data,dict) or not isinstance(data.get('rows'),list) or data.get('error'):raise ValueError('Unerwartete API-Antwort.')
    if isinstance(data.get('total'),int) and data['total']>len(data['rows']):raise ValueError('Unvollständige Geräteliste (Pagination).')
    return data['rows']


def mac(value):
    v=str(value or '').strip().lower().replace('-',':')
    if not re.fullmatch(r'[0-9a-f]{2}(?::[0-9a-f]{2}){5}',v) or v=='00:00:00:00:00:00' or int(v[:2],16)&1:return ''
    return v


def ipv4(value):
    try:
        a=ipaddress.ip_address(value)
        if a.version==4 and any(a in n for n in PRIVATE):return str(a)
    except (ValueError,TypeError):pass
    return ''


def text(value,limit=250):
    return re.sub(r'[\x00-\x1f\x7f]','',str(value or ''))[:limit]


def observed(row):
    val=row.get('last_seen_at')
    try:
        if isinstance(val,bool):raise ValueError()
        dt=datetime.fromtimestamp(float(val),timezone.utc)
        if 2000<=dt.year and dt.timestamp()<=time.time()+300:return dt.isoformat(timespec='seconds')
    except (TypeError,ValueError,OverflowError,OSError):pass
    # Do not guess timezone of legacy display strings.
    return ''


def tokens(value):
    if isinstance(value,list):return [str(x).strip() for x in value]
    return re.split(r'[,;\s]+',str(value or '').strip())


def normalize(devices, interfaces, hosts=(), leases=()):
    bymac={}; byclient={}; leaseby={}
    for h in hosts:
        if not isinstance(h,dict):continue
        for m in tokens(h.get('hwaddr')):
            m=mac(m)
            if m:bymac.setdefault(m,[]).append(h)
        cid=str(h.get('client_id') or '').lower()
        if cid and cid!='*':byclient.setdefault(cid,[]).append(h)
    for lease in leases:
        if isinstance(lease,dict) and mac(lease.get('hwaddr')):leaseby.setdefault(mac(lease['hwaddr']),[]).append(lease)
    result={}; skipped=0
    for d in devices:
        if not isinstance(d,dict):skipped+=1;continue
        m=mac(d.get('mac')); ip=ipv4(d.get('ip'))
        if not m or not ip:skipped+=1;continue
        seen=observed(d); label=text(d.get('vlan') or d.get('interface'))
        matching=[l for l in leaseby.get(m,[]) if ipv4(l.get('address'))==ip]
        lease=matching[0] if len(matching)==1 else {}
        matches=list(bymac.get(m,[]))
        for h in byclient.get(str(lease.get('client_id') or '').lower(),[]):
            if h not in matches:matches.append(h)
        host=matches[0] if len(matches)==1 else {}
        dns=text(host.get('host')); dm=text(d.get('hostname')); lname=text(lease.get('hostname'))
        name=dns or dm or (lname if lname!='*' else '') or ip
        reserved=[a for a in (ipv4(a) for a in tokens(host.get('ip'))) if a]
        data=dict(mac=m,ip=ip,name=name,dm_name=dm,dns_name=dns,lease_name=lname,vendor=text(d.get('vendor')),seen=seen,interface=label,interface_name=text(interfaces.get(label,label)),status=text(d.get('status')),known=bool(d.get('is_known')),reserved=reserved,dhcp_type='mehrdeutig' if len(matches)>1 else 'reserviert' if reserved else 'dynamisch' if lease else 'unbekannt')
        if m not in result or data['seen']>result[m]['seen']:result[m]=data
    return list(result.values()),skipped


def credentials(data):
    key=str(data.get('key','')).strip(); secret=str(data.get('secret','')).strip()
    if not key or not secret or ':' in key or max(len(key),len(secret))>2048 or any(ord(x)<32 for x in key+secret):raise ValueError('API-Key und Secret erforderlich.')
    return key,secret


def collect(cfg,key,secret):
    checks=[]; outputs={}
    paths=[('system',SYSTEM),('plugin',PLUGIN),('devices',DEVICES),('interfaces',INTERFACES)]
    if cfg['dhcp']:paths += [('hosts',HOSTS),('leases',LEASES)]
    for name,path in paths:
        try:
            status,data=request(cfg,path,key,secret)
            if status!=200:
                message='Authentifizierung fehlgeschlagen' if status==401 else 'Zugriff verweigert' if status==403 else 'API nicht verfügbar' if status==404 else 'HTTP '+str(status)
                checks.append({'name':name,'ok':False,'message':message,'permission':PERMISSIONS[name]});continue
            if name in ('devices','hosts','leases'):data=rows(data)
            elif name=='system' and not firmware(data):raise ValueError('Firmware nicht erkannt.')
            elif name=='plugin' and (not isinstance(data,dict) or not data.get('version')):raise ValueError('Plugin-Version nicht erkannt.')
            elif name=='interfaces' and isinstance(data,list) and not data:data={}
            elif name=='interfaces' and not isinstance(data,dict):raise ValueError('Schnittstellen-Antwort ungültig.')
            outputs[name]=data; checks.append({'name':name,'ok':True,'message':'Verfügbar','permission':PERMISSIONS[name]})
        except Exception as exc:
            checks.append({'name':name,'ok':False,'message':safe_error(exc),'permission':PERMISSIONS[name]})
    devices,skipped=normalize(outputs.get('devices',[]),outputs.get('interfaces',{}),outputs.get('hosts',[]),outputs.get('leases',[]))
    fw=firmware(outputs.get('system'))
    return {'ok':all(c['ok'] for c in checks),'firmware':fw,'plugin_version':text(outputs.get('plugin',{}).get('version')),'checks':checks,'devices':devices,'skipped':skipped,'total':len(devices)}


def init(c):
    c.executescript('''
    CREATE TABLE IF NOT EXISTS integrations(id TEXT PRIMARY KEY,kind TEXT NOT NULL,config TEXT NOT NULL,firmware TEXT DEFAULT '',plugin_version TEXT DEFAULT '',last_attempt TEXT DEFAULT '',last_success TEXT DEFAULT '',state TEXT DEFAULT 'offen',checks TEXT DEFAULT '[]',device_count INTEGER DEFAULT 0,detail TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS integration_devices(source_id TEXT NOT NULL,mac TEXT NOT NULL,device_id TEXT NOT NULL,data TEXT NOT NULL,auto_name TEXT DEFAULT '',PRIMARY KEY(source_id,mac));
    CREATE TABLE IF NOT EXISTS integration_addresses(device_id TEXT NOT NULL,source_id TEXT NOT NULL,ip TEXT NOT NULL,first_seen TEXT NOT NULL,last_seen TEXT NOT NULL,PRIMARY KEY(device_id,source_id,ip));
    ''')


def secret_path(db, ident):
    if not re.fullmatch(r'[0-9a-f-]{36}',ident):raise ValueError('Ungültige Integrations-ID.')
    return Path(db).parent/('.opnsense-'+ident+'.json')


def write_secret(db,ident,key,secret):
    path=secret_path(db,ident);tmp=path.with_name(path.name+'.'+uuid.uuid4().hex+'.tmp')
    try:
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as f:json.dump({'key':key,'secret':secret},f)
        os.replace(tmp,path)
    finally:tmp.unlink(missing_ok=True)


def read_secret(db,ident):
    p=secret_path(db,ident)
    if p.stat().st_mode & 0o077:raise ValueError('Zugangsdatei hat unsichere Berechtigungen.')
    return credentials(json.loads(p.read_text()))


def public_sources(c):
    out=[]
    for r in c.execute('SELECT * FROM integrations ORDER BY id'):
        d=dict(r);d['config']=json.loads(d['config']);d['checks']=json.loads(d['checks']);out.append(d)
    return out


def preview(c, data,source_id=''):
    new=existing=ambiguous=0
    for d in data:
        mapped=c.execute('SELECT device_id FROM integration_devices WHERE source_id=? AND mac=?',(source_id,d['mac'])).fetchone()
        matches=c.execute('SELECT id FROM devices WHERE lower(mac)=?',(d['mac'],)).fetchall()
        if mapped and c.execute('SELECT 1 FROM devices WHERE id=?',(mapped[0],)).fetchone():existing+=1
        elif len(matches)==1:existing+=1
        elif len(matches)>1:ambiguous+=1
        else:new+=1
    return dict(new=new,existing=existing,ambiguous=ambiguous)


def ingest(c,source_id,devices,classify,now):
    counts={'new':0,'updated':0,'ambiguous':0};groups=[dict(r) for r in c.execute('SELECT * FROM groups')]
    for d in devices:
        m=d['mac']; link=c.execute('SELECT * FROM integration_devices WHERE source_id=? AND mac=?',(source_id,m)).fetchone()
        old=c.execute('SELECT * FROM devices WHERE id=?',(link['device_id'],)).fetchone() if link else None
        if old is None:
            matches=c.execute('SELECT * FROM devices WHERE lower(mac)=?',(m,)).fetchall()
            if len(matches)>1:counts['ambiguous']+=1;continue
            old=matches[0] if matches else None
        auto_name=d['name']; previous=link['auto_name'] if link else ''
        if old:
            ident=old['id']; name=old['name']
            if name in (old['ip'],previous,'') and auto_name:name=auto_name
            # A stale observation must not revert a newer address from another source.
            newer=not old['last_seen'] or (d['seen'] and d['seen']>=old['last_seen'])
            ip=d['ip'] if newer else old['ip']; seen=max(old['last_seen'],d['seen'])
            c.execute('UPDATE devices SET name=?,ip=?,vendor=?,last_seen=? WHERE id=?',(name,ip,d['vendor'] or old['vendor'],seen,ident));counts['updated']+=1
        else:
            ident=str(uuid.uuid4());sug=classify({'name':auto_name,'vendor':d['vendor'],'services':[]},groups)
            c.execute('INSERT INTO devices(id,name,ip,mac,vendor,logo,last_seen,created) VALUES(?,?,?,?,?,?,?,?)',(ident,auto_name,d['ip'],m,d['vendor'],sug['logo'],d['seen'],now()));counts['new']+=1
        c.execute('INSERT INTO integration_devices VALUES(?,?,?,?,?) ON CONFLICT(source_id,mac) DO UPDATE SET device_id=excluded.device_id,data=excluded.data,auto_name=excluded.auto_name',(source_id,m,ident,json.dumps(d,ensure_ascii=False),auto_name))
        if d['seen']:
            c.execute('INSERT INTO integration_addresses VALUES(?,?,?,?,?) ON CONFLICT(device_id,source_id,ip) DO UPDATE SET first_seen=min(first_seen,excluded.first_seen),last_seen=max(last_seen,excluded.last_seen)',(ident,source_id,d['ip'],d['seen'],d['seen']))
    return counts


def enrich(c,ds,sources):
    source_map={s['id']:s for s in sources};device_map={d['id']:d for d in ds}
    for d in ds:d['sources']=[];d['address_history']=[]
    for r in c.execute('SELECT * FROM integration_devices'):
        if r['device_id'] not in device_map:continue
        data=json.loads(r['data']);source=source_map.get(r['source_id']);data['source_id']=r['source_id'];data['source']='OPNsense / Device Monitor';data['host']=source['config']['host'] if source else 'Entfernte Integration';data['source_state']=source['state'] if source else 'entfernt';device_map[r['device_id']]['sources'].append(data)
    for r in c.execute('SELECT * FROM integration_addresses ORDER BY last_seen DESC'):
        if r['device_id'] in device_map:device_map[r['device_id']]['address_history'].append(dict(r))


def record(c,ident,result,counts=None):
    stamp=timestamp();ok=result['ok'];detail=(f"{counts['new']} neu · {counts['updated']} aktualisiert · {counts['ambiguous']} mehrdeutig · {result['skipped']} übersprungen" if ok and counts is not None else 'API-Prüfung fehlgeschlagen; bisherige Daten bleiben erhalten.')
    c.execute('UPDATE integrations SET firmware=CASE WHEN ?<>\'\' THEN ? ELSE firmware END,plugin_version=CASE WHEN ?<>\'\' THEN ? ELSE plugin_version END,last_attempt=?,last_success=CASE WHEN ? THEN ? ELSE last_success END,state=?,checks=?,device_count=CASE WHEN ? THEN ? ELSE device_count END,detail=? WHERE id=?',(result['firmware'],result['firmware'],result['plugin_version'],result['plugin_version'],stamp,ok,stamp,'verbunden' if ok else 'Fehler',json.dumps(result['checks'],ensure_ascii=False),ok,result['total'],detail,ident))
