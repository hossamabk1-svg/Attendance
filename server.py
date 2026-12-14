from contextlib import contextmanager
import os, sqlite3, secrets, hashlib, hmac, json, math, csv, io, time, re
from pathlib import Path
from datetime import datetime, timezone
from zoneinfo import ZoneInfo
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
DB = Path(os.environ.get('ATTENDANCE_DB', str(ROOT/'attendance.sqlite3')))
TZ = ZoneInfo(os.environ.get('APP_TIMEZONE','Asia/Riyadh'))
SECURE = os.environ.get('SECURE_COOKIE','0') == '1'
TTL = 12*3600

@contextmanager
def db():
    c=sqlite3.connect(DB,timeout=15,isolation_level=None)
    c.row_factory=sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    try:
        yield c
    finally:
        c.close()

def password_hash(p, salt=None):
    salt=salt or secrets.token_hex(16)
    return salt+'$'+hashlib.scrypt(p.encode(),salt=bytes.fromhex(salt),n=16384,r=8,p=1).hex()

def verify(p, stored):
    return hmac.compare_digest(password_hash(p,stored.split('$')[0]),stored)

def init():
    DB.parent.mkdir(parents=True,exist_ok=True)
    with db() as c:
        c.executescript("""PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL, pass TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','employee')));
        CREATE TABLE IF NOT EXISTS sites(id INTEGER PRIMARY KEY, name TEXT NOT NULL, lat REAL NOT NULL, lon REAL NOT NULL, radius REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS attendance(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), site_id INTEGER NOT NULL REFERENCES sites(id), site_name TEXT NOT NULL, in_time INTEGER NOT NULL, out_time INTEGER, in_distance REAL NOT NULL, out_distance REAL, in_accuracy REAL NOT NULL, out_accuracy REAL);
        CREATE UNIQUE INDEX IF NOT EXISTS only_one_open ON attendance(user_id) WHERE out_time IS NULL;
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), csrf TEXT NOT NULL, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS attempts(key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires INTEGER NOT NULL);""")
        if not c.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
            p=os.environ.get('ADMIN_PASSWORD','')
            if len(p)<12: raise SystemExit('Set ADMIN_PASSWORD to at least 12 characters before first startup.')
            c.execute('INSERT INTO users(username,name,pass,role) VALUES (?,?,?,?)',('admin','مدير النظام',password_hash(p),'admin'))

def distance(a,b,c,d):
    a,b,c,d=map(math.radians,(a,b,c,d))
    x=math.sin((c-a)/2)**2+math.cos(a)*math.cos(c)*math.sin((d-b)/2)**2
    return 6371000*2*math.asin(math.sqrt(min(1,max(0,x))))

def local(t):
    return datetime.fromtimestamp(t,timezone.utc).astimezone(TZ).strftime('%Y-%m-%d %H:%M:%S') if t is not None else ''

def rows(c,user=None):
    q='SELECT a.*,u.name,u.username FROM attendance a JOIN users u ON u.id=a.user_id'
    args=()
    if user is not None: q+=' WHERE user_id=?'; args=(user,)
    result=[]
    for r in c.execute(q+' ORDER BY in_time DESC,id DESC',args):
        x=dict(r); x['in_local']=local(r['in_time']); x['out_local']=local(r['out_time']); x['minutes']=round((r['out_time']-r['in_time'])/60,1) if r['out_time'] is not None else None
        result.append(x)
    return result

class APIError(Exception):
    def __init__(self,msg,status=400): self.msg=msg; self.status=status

def number(v,low,high):
    if isinstance(v,bool) or not isinstance(v,(int,float)) or not math.isfinite(v) or not low<=v<=high: raise APIError('قيمة رقمية غير صالحة')
    return float(v)

def string(v,limit=100):
    if not isinstance(v,str) or not v.strip() or len(v)>limit: raise APIError('بيانات غير صالحة')
    return v.strip()

class Handler(BaseHTTPRequestHandler):
    def send(self, status, data, kind='application/json; charset=utf-8',cookie=None,extra=None):
        if not isinstance(data,bytes): data=json.dumps(data,ensure_ascii=False).encode()
        self.send_response(status); self.send_header('Content-Type',kind); self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Referrer-Policy','no-referrer'); self.send_header('X-Frame-Options','DENY'); self.send_header('Permissions-Policy','geolocation=(self)'); self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        if SECURE: self.send_header('Strict-Transport-Security','max-age=31536000')
        if cookie: self.send_header('Set-Cookie',cookie)
        for k,v in (extra or {}).items(): self.send_header(k,v)
        self.end_headers(); self.wfile.write(data)
    def cookie(self,value,age): return f'abk_session={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}'+('; Secure' if SECURE else '')
    def session(self,c):
        ck=SimpleCookie()
        try: ck.load(self.headers.get('Cookie','')); token=ck['abk_session'].value
        except Exception: raise APIError('سجل الدخول أولاً',401)
        r=c.execute('SELECT s.*,u.name,u.username,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE token=? AND expires>?',(token,int(time.time()))).fetchone()
        if not r: raise APIError('سجل الدخول أولاً',401)
        return r
    def body(self):
        if self.headers.get('Content-Type','').split(';')[0]!='application/json' or self.headers.get('X-App-Request')!='1': raise APIError('طلب غير صالح',403)
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=16000: raise ValueError()
            d=json.loads(self.rfile.read(n))
            if not isinstance(d,dict): raise ValueError()
            return d
        except (ValueError,UnicodeError): raise APIError('بيانات الطلب غير صالحة')
    def do_GET(self): self.dispatch('GET')
    def do_POST(self): self.dispatch('POST')
    def dispatch(self,method):
        try:
            path=urlparse(self.path).path
            if method=='GET' and path in ('/','/app.js','/style.css','/manifest.webmanifest','/icon.svg'):
                name,kind={'/':('index.html','text/html; charset=utf-8'),'/app.js':('app.js','text/javascript; charset=utf-8'),'/style.css':('style.css','text/css; charset=utf-8'),'/manifest.webmanifest':('manifest.webmanifest','application/manifest+json'),'/icon.svg':('icon.svg','image/svg+xml')}[path]
                return self.send(200,(ROOT/name).read_bytes(),kind)
            if method=='GET' and path=='/health': return self.send(200,{'ok':True})
            with db() as c:
                if method=='POST': d=self.body()
                if path=='/api/login' and method=='POST':
                    user=string(d.get('username'),64).lower(); p=d.get('password')
                    if not isinstance(p,str) or len(p)>256: raise APIError('بيانات الدخول غير صحيحة',401)
                    now=int(time.time()); key='user:'+user
                    c.execute('BEGIN IMMEDIATE'); c.execute('DELETE FROM attempts WHERE expires<=?',(now,)); a=c.execute('SELECT count FROM attempts WHERE key=?',(key,)).fetchone()
                    if a and a['count']>=8: c.execute('COMMIT'); raise APIError('محاولات كثيرة. حاول بعد 15 دقيقة.',429)
                    u=c.execute('SELECT * FROM users WHERE username=?',(user,)).fetchone()
                    good=verify(p,u['pass']) if u else (password_hash(p,'00'*16) and False)
                    if not good:
                        c.execute('INSERT INTO attempts VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET count=count+1',(key,now+900)); c.execute('COMMIT'); raise APIError('بيانات الدخول غير صحيحة',401)
                    c.execute('DELETE FROM attempts WHERE key=?',(key,)); c.execute('DELETE FROM sessions WHERE expires<=?',(now,)); token=secrets.token_urlsafe(32); csrf=secrets.token_urlsafe(24)
                    c.execute('INSERT INTO sessions VALUES(?,?,?,?)',(token,u['id'],csrf,now+TTL)); c.execute('COMMIT')
                    return self.send(200,{'ok':True},cookie=self.cookie(token,TTL))
                s=self.session(c)
                if method=='POST' and not hmac.compare_digest(self.headers.get('X-CSRF-Token',''),s['csrf']): raise APIError('أعد تحميل الصفحة',403)
                admin=s['role']=='admin'
                if path=='/api/state' and method=='GET':
                    return self.send(200,{'name':s['name'],'role':s['role'],'csrf':s['csrf'],'timezone':str(TZ),'sites':[dict(r) for r in c.execute('SELECT * FROM sites ORDER BY id')],'records':rows(c,None if admin else s['user_id']),'users':[dict(r) for r in c.execute("SELECT id,username,name FROM users WHERE role='employee' ORDER BY id")] if admin else []})
                if path=='/api/logout' and method=='POST':
                    c.execute('DELETE FROM sessions WHERE token=?',(s['token'],)); return self.send(200,{'ok':True},cookie=self.cookie('',0))
                if path=='/api/sites' and method=='POST' and admin:
                    name=string(d.get('name')); lat=number(d.get('lat'),-90,90); lon=number(d.get('lon'),-180,180); radius=number(d.get('radius'),50,1000)
                    c.execute('INSERT INTO sites(name,lat,lon,radius) VALUES (?,?,?,?)',(name,lat,lon,radius)); return self.send(200,{'ok':True})
                if path=='/api/users' and method=='POST' and admin:
                    name=string(d.get('name')); user=string(d.get('username'),64).lower(); p=d.get('password')
                    if not re.fullmatch(r'[a-z0-9_.-]{3,64}',user) or not isinstance(p,str) or not 12<=len(p)<=256: raise APIError('اسم دخول إنجليزي 3 أحرف على الأقل وكلمة مرور 12 حرفاً على الأقل')
                    try: c.execute('INSERT INTO users(username,name,pass,role) VALUES(?,?,?,?)',(user,name,password_hash(p),'employee'))
                    except sqlite3.IntegrityError: raise APIError('اسم الدخول مستخدم بالفعل',409)
                    return self.send(200,{'ok':True})
                if path=='/api/stamp' and method=='POST' and not admin:
                    mode=d.get('mode'); site_id=d.get('site_id'); lat=number(d.get('lat'),-90,90); lon=number(d.get('lon'),-180,180); acc=number(d.get('accuracy'),0,10000)
                    if mode not in ('in','out') or type(site_id) is not int: raise APIError('طلب غير صالح')
                    if acc>50: raise APIError('دقة GPS ضعيفة. تحرك لمكان مفتوح وحاول مرة أخرى.')
                    c.execute('BEGIN IMMEDIATE'); site=c.execute('SELECT * FROM sites WHERE id=?',(site_id,)).fetchone()
                    if not site: raise APIError('موقع غير موجود')
                    dist=distance(lat,lon,site['lat'],site['lon'])
                    if dist+acc>site['radius']: raise APIError(f'لا يمكن تأكيد وجودك داخل النطاق. المسافة {dist:.0f} متر، والدقة ±{acc:.0f} متر.')
                    opened=c.execute('SELECT * FROM attendance WHERE user_id=? AND out_time IS NULL',(s['user_id'],)).fetchone(); now=int(time.time())
                    if mode=='in':
                        if opened: raise APIError('لديك حضور مفتوح بالفعل',409)
                        c.execute('INSERT INTO attendance(user_id,site_id,site_name,in_time,in_distance,in_accuracy) VALUES(?,?,?,?,?,?)',(s['user_id'],site_id,site['name'],now,dist,acc))
                    else:
                        if not opened: raise APIError('لا يوجد حضور مفتوح',409)
                        if opened['site_id']!=site_id: raise APIError('يجب تسجيل الانصراف من موقع الحضور نفسه')
                        if now<opened['in_time']: raise APIError('خطأ في ساعة الخادم',409)
                        c.execute('UPDATE attendance SET out_time=?,out_distance=?,out_accuracy=? WHERE id=?',(now,dist,acc,opened['id']))
                    c.execute('COMMIT'); return self.send(200,{'ok':True,'distance':round(dist),'time':local(now)})
                if path=='/api/export' and method=='GET' and admin:
                    out=io.StringIO(); w=csv.writer(out); w.writerow(['الموظف','الحساب','الموقع','الحضور','الانصراف','الدقائق','المسافة عند الحضور (م)','المسافة عند الانصراف (م)'])
                    def safe(v): return "'"+v if isinstance(v,str) and v.lstrip().startswith(('=','+','-','@','\t','\r')) else v
                    for r in rows(c): w.writerow([safe(r[k]) for k in ('name','username','site_name','in_local','out_local','minutes','in_distance','out_distance')])
                    return self.send(200,('\ufeff'+out.getvalue()).encode(),'text/csv; charset=utf-8',extra={'Content-Disposition':'attachment; filename="attendance.csv"'})
                raise APIError('الصفحة غير متاحة أو ليس لديك صلاحية',404)
        except APIError as e: self.send(e.status,{'error':e.msg})
        except Exception as e:
            self.log_error('Internal error: %r',e); self.send(500,{'error':'حدث خطأ بالخادم'})

if __name__=='__main__':
    init(); port=int(os.environ.get('PORT','8000')); host=os.environ.get('HOST','127.0.0.1'); print(f'ABK Attendance: http://{host}:{port}',flush=True); ThreadingHTTPServer((host,port),Handler).serve_forever()
