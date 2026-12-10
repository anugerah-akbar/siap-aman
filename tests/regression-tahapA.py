import json, urllib.request, urllib.error, time, re
import os
B=os.environ.get("SIAP_TEST_BASE","http://127.0.0.1:3321")
def req(m,p,body=None,tok=None,hdr=None,raw=None):
    h={"Content-Type":"application/json"}
    if tok: h["Authorization"]="Bearer "+tok
    if hdr: h.update(hdr)
    data=raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    r=urllib.request.Request(B+p,method=m,data=data,headers=h)
    try:
        with urllib.request.urlopen(r,timeout=30) as x: return x.status, dict(x.headers), x.read().decode()
    except urllib.error.HTTPError as e: return e.code, dict(e.headers), e.read().decode()
    except Exception as e: return 0, {}, str(e)
ok=0; fail=0
def ck(name,cond,extra=""):
    global ok,fail
    print(("LULUS " if cond else "GAGAL ")+name+(" "+extra if extra else ""))
    ok+= 1 if cond else 0; fail+= 0 if cond else 1
# daftar pengguna uji
st,_,t=req("POST","/api/auth/register",{"name":"Uji A","email":"ujia@test.id","password":"KataSandiKuat123!"})
d=json.loads(t); tokA=d.get("token"); ck("daftar A",st==201,str(st))
# verifikasi via db
db=json.load(open(os.environ.get("SIAP_TEST_DB","/tmp/auditA/data/db.json")))
# token verifikasi tidak tersimpan mentah; pakai jalur: set emailVerified langsung utk uji (mekanik token sudah terbukti audit fungsi)
for u in db["users"]:
    if u["email"]=="ujia@test.id": u["emailVerified"]=True
json.dump(db,open(os.environ.get("SIAP_TEST_DB","/tmp/auditA/data/db.json"),"w"))
# 1) hapus akun tanpa kata sandi -> 401; kata sandi salah -> 401
st,_,t=req("POST","/api/auth/delete-account",{},tokA); ck("hapus akun tanpa sandi ditolak",st==401,str(st))
st,_,t=req("POST","/api/auth/delete-account",{"password":"salah"},tokA); ck("hapus akun sandi salah ditolak",st==401,str(st))
st,_,t=req("GET","/api/auth/me",tok=tokA); ck("akun A masih hidup",st==200)
# 2) nama >100 ditolak
st,_,t=req("POST","/api/auth/register",{"name":"x"*101,"email":"ujib@test.id","password":"KataSandiKuat123!"})
ck("nama 101 karakter ditolak",st==400,str(st))
st,_,t=req("POST","/api/auth/profile",{"name":"y"*101},tokA); ck("profil nama 101 ditolak",st==400,str(st))
# 3) body >64KB -> 413
st,_,t=req("POST","/api/auth/login",raw=b'{"email":"a@b.id","password":"'+b"x"*70000+b'"}')
ck("body besar -> 413",st==413,str(st))
# 4) DELETE tidak ada -> 404
st,_,t=req("DELETE","/api/scans/tidakada123",tok=tokA); ck("hapus pindai tak ada -> 404",st==404,str(st))
st,_,t=req("DELETE","/api/schedules/tidakada123",tok=tokA); ck("hapus jadwal tak ada -> 404",st==404,str(st))
# 5) jadwal: buat lalu ubah frekuensi
st,_,t=req("POST","/api/schedules",{"target":"example.com","freq":"mingguan"},tokA)
sch=json.loads(t).get("schedule",{}); sid=sch.get("id"); ck("jadwal dibuat",st==201 and sid,str(st))
st,_,t=req("POST","/api/schedules/"+sid,{"freq":"harian","target":"example.org"},tokA)
d=json.loads(t); ck("jadwal diubah freq+target",st==200 and d.get("schedule",{}).get("freq")=="harian" and "example.org" in str(d.get("schedule",{}).get("target")),str(st))
# 6) API v1: header rate-limit + konkurensi
st,_,t=req("POST","/api/auth/apikey",{},tokA); key=json.loads(t).get("apiKey") or json.loads(t).get("key")
ck("api key dibuat",bool(key),str(st))
st,h,t=req("POST","/api/v1/scan",{"url":"example.com"},hdr={"X-API-Key":key or ""})
ck("v1 scan 200 + header RL",st==200 and h.get("X-RateLimit-Limit")=="60",str(st)+" "+str(h.get("X-RateLimit-Remaining")))
# 7) kuota anon tidak terpakai oleh validasi gagal: 6x target invalid lalu target valid masih diterima (lokal tanpa turnstile)
for i in range(6):
    req("POST","/api/scan/anon/start",{"url":"http://127.0.0.1/","authorized":True})
st,_,t=req("POST","/api/scan/anon/start",{"url":"example.com","authorized":True})
ck("kuota anon utuh sesudah validasi gagal",st==202,str(st))
# 8) lockout rotasi XFF: 5 gagal XFF 7.7.7.7 lalu sandi benar XFF 7.7.7.8 (entri terakhir) -> tetap terkunci? kunci email|ip: ip berubah -> lolos kunci IP, tapi kunci email global butuh 10. Uji: 10 gagal berganti XFF -> sandi benar ditolak 429
for i in range(10):
    req("POST","/api/auth/login",{"email":"ujia@test.id","password":"salah"},hdr={"X-Forwarded-For":f"9.9.9.{i}"})
st,_,t=req("POST","/api/auth/login",{"email":"ujia@test.id","password":"KataSandiKuat123!"},hdr={"X-Forwarded-For":"9.9.9.99"})
ck("lockout email global anti-rotasi IP",st==429,str(st))
# 9) timing: user tak ada vs ada (kasar)
import statistics
def tm(email):
    ts=[]
    for _ in range(3):
        t0=time.time(); req("POST","/api/auth/login",{"email":email,"password":"salah"},hdr={"X-Forwarded-For":"8.8.8.8"}); ts.append(time.time()-t0)
    return statistics.median(ts)
ta=tm("tidakada@test.id"); tb=tm("ujia@test.id")
ck("timing login setara (dummy scrypt)",ta>0.02 and abs(ta-tb)<0.25,f"{ta:.3f} vs {tb:.3f}")
print(f"\nTOTAL: {ok} lulus, {fail} gagal")

# --- Pemeriksaan tetap Tahap B (statis, 2026-12-10) ---
import pathlib
_app = pathlib.Path(__file__).resolve().parent.parent.joinpath("public/app.js").read_text(encoding="utf-8")
_idx = pathlib.Path(__file__).resolve().parent.parent.joinpath("public/index.html").read_text(encoding="utf-8")
ck("B: pubToggle hanya di viewHasil", _app.count('id="pubToggle"') == 1 and _app.index('id="pubToggle"') > _app.index("async function viewHasil"))
ck("B: tanpa alert/confirm bawaan", "alert(" not in _app.replace('role="alert"', "") and "confirm(" not in _app.replace("confirmDialog", ""))
ck("B: turnstile compact sempit", 'size:window.innerWidth<640?"compact":"flexible"' in _app)
ck("B: summary 44px", "summary{min-height:44px" in _idx)
ck("B: tombol kontras AA", "background:#0d7a34" in _idx)
ck("B: nav bawah label pendek anti-luap", "font-size:11px;line-height:1.1;overflow-wrap:anywhere" in _idx and "bnShort" in _app)
print(f"\nTAHAP B STATIS: {ok} lulus kumulatif, {fail} gagal")

# --- Pemeriksaan tetap Tahap C (statis, 2026-12-10) ---
ck("C: kisi Beranda 2x2", "whygrid" in _app and "whygrid" in _idx)
ck("C: ringkasan+saringan temuan", "findingsBlock" in _app and "data-filt" in _app and "sumchip" in _idx)
ck("C: Belajar satu lencana", "badge purple" not in _app and "progbar" in _app)
ck("C: nominal Kisah sejajar", "storyhead" in _app and "class=\"amt\"" in _app)
ck("C: kerangka muat", _app.count('class="skel"') >= 8 and 'L("Memuat…' not in _app)
print(f"\nTAHAP C STATIS: {ok} lulus kumulatif, {fail} gagal")

# --- Pemeriksaan tetap Tahap D (statis, 2026-12-11) ---
_sw = pathlib.Path(__file__).resolve().parent.parent.joinpath("public/sw.js")
ck("D: service worker ada & berstrategi", _sw.exists() and "skipWaiting" in _sw.read_text(encoding="utf-8") and "/api/" in _sw.read_text(encoding="utf-8"))
ck("D: registrasi SW tanpa tombol pasang (keputusan pengguna)", "serviceWorker" in _app and "beforeinstallprompt" not in _app and "installBtn" not in _app)
ck("D: apple-touch-icon", "apple-touch-icon" in _idx)
print(f"\nTAHAP D STATIS: {ok} lulus kumulatif, {fail} gagal")
_swtxt = _sw.read_text(encoding="utf-8") if _sw.exists() else ""
ck("D2: nama logo putih benar di SW", "logo-wordmark-putih.webp" in _swtxt and "logo-wordmark-white" not in _swtxt)
ck("D2: simpan cangkang per-berkas", "c.add(u).catch" in _swtxt)
print(f"\nTAHAP D2 STATIS: {ok} lulus kumulatif, {fail} gagal")

# --- Pemeriksaan tetap putaran cek ulang 2 (2026-12-11) ---
ck("R2: saringan terbaca tema terang", "var(--chip" not in _idx and ".filtrow button{" in _idx)
ck("R2: saringan Info", 'data-filt="info"' in _app)
ck("R2: label kekuatan kata sandi", "Kekuatan kata sandi" in _app)
ck("R2: footer menempel bawah", "margin-top:auto" in _idx)
ck("R2: pil nav aktif jelas", ".nav a.on" in _idx and "background:#0d7a34" in _idx)
_srv = pathlib.Path(__file__).resolve().parent.parent.joinpath("server.js").read_text(encoding="utf-8")
ck("R2: tanggal sertifikat lokal", "fmtTgl" in _srv)
ck("R2: badge rapat", "text-anchor=\"middle\"" in _srv)
print(f"\nPUTARAN 2 STATIS: {ok} lulus kumulatif, {fail} gagal")

# --- Pemeriksaan tetap putaran mata 3 (2026-12-11) ---
ck("R3: pil nav aktif putih", ".nav a.on,.nav a.on:visited{color:#fff!important" in _idx)
ck("R3: Turnstile render ulang aman", "turnstile.remove(tsWidgetId)" in _app and "box.isConnected" in _app)
ck("R3: gulir ke atas saat pindah", "window.scrollTo(0,0)" in _app)
print(f"\nPUTARAN 3 STATIS: {ok} lulus kumulatif, {fail} gagal")

# --- Pemeriksaan tetap putaran mata 4 (2026-12-11) ---
ck("R4: Turnstile wadah segar + applyTheme", "replaceWith(fresh)" in _app and "initTurnstile();" in _app.split("function applyTheme")[1][:1200])
ck("R4: label status ramah", "Belum ada pemeriksaan" in _app)
print(f"\nPUTARAN 4 STATIS: {ok} lulus kumulatif, {fail} gagal")

# --- Pemeriksaan tetap sapuan final (2026-12-11) ---
ck("F: spasi tingkat jelas", 'tingkat")}: ' in _app)
ck("F: tanggal bukti lama lokal", "GMT/g" in _app)
ck("F: navigasi dari /r/ berfungsi", "pm&&!location.hash" in _app and "onPublic" in _app)
ck("F: logo Tentang ikut tema", 'id="aboutLogo" src="${document.documentElement.dataset.theme' in _app)
_srv2 = pathlib.Path(__file__).resolve().parent.parent.joinpath("server.js").read_text(encoding="utf-8")
ck("F: hadiah & tanggal Program rapi", "fmtTglId" in _srv2 and '"?"' not in _srv2.split("bounty_reward_min")[1][:400])
ck("F: ruang widget dicadangkan", "#tsBox{min-height:65px}" in _idx)
print(f"\nSAPUAN FINAL STATIS: {ok} lulus kumulatif, {fail} gagal")

# --- Pemeriksaan tetap tanggal sertifikat (2026-12-11) ---
ck("F2: tanggal sertifikat lokal semua tampilan", "locTgl(r.cert.validTo)" in _app and "function fDetail(f){ return locDates" in _app)
print(f"\nF2 STATIS: {ok} lulus kumulatif, {fail} gagal")
ck("F3: tanggal sertifikat UTC konsisten", 'timeZone:"UTC"' in _app and 'language:LANG==="en"?"en":"id"' in _app)
print(f"\nF3 STATIS: {ok} lulus kumulatif, {fail} gagal")

# --- Pemeriksaan tetap Audit Putaran 3 (2026-12-11) ---
_srv3 = pathlib.Path(__file__).resolve().parent.parent.joinpath("server.js").read_text(encoding="utf-8")
ck("A3: webhook pin IP ber-family (D-02)", "pinnedLookup(g.ip, g.family)" in _srv3)
ck("A3: bukti cookie teredaksi (D-01)", "cookieEvidence" in _srv3 and "•••" in _srv3 and 'cookies.join' not in _srv3)
ck("A3: rahasia TOTP terenkripsi (D-04)", "enc:v1:" in _srv3 and "createCipheriv" in _srv3)
ck("A3: v1 job terdaftar konkurensi (D-03)", _srv3.count("scanJobs.set(job.id, job)") >= 3)
ck("A3: undangan tim menunggu persetujuan (D-11)", 'status: "diundang"' in _srv3 and "/api/team/respond" in _srv3)
ck("A3: Turnstile sebelum validasi target anon (D-08)", _srv3.split("/api/scan/anon/start")[1].index("checkTurnstile") < _srv3.split("/api/scan/anon/start")[1].index("validateTarget"))
ck("A3: body terlalu besar menghentikan handler (D-09)", "tooLarge: true" in _srv3)
ck("A3: tanpa onclick inline (D-05)", 'onclick="route()"' not in _app and "data-retry" in _app)
ck("A3: label nav bawah pendek + aria-current (P1-1/P2-7)", "bnShort" in _app and 'aria-current="page"' in _app)
ck("A3: menu aktif ikut tema (P2-1)", ".bottomnav a.on{color:var(--ok)" in _idx)
ck("A3: target sentuh tren 24 + keyboard (P1-2)", 'r="24"' in _app and 'tabindex="0"' in _app)
ck("A3: Belajar tanpa render ulang (P1-3)", "cb.closest(\".card\")" in _app)
ck("A3: garis kolom kuat (P2-3)", "--line-strong" in _idx)
ck("A3: logo ramping", pathlib.Path(__file__).resolve().parent.parent.joinpath("public/logo-wordmark.webp").stat().st_size < 30000)
print(f"\nAUDIT PUTARAN 3 STATIS: {ok} lulus kumulatif, {fail} gagal")

# --- Dinamis Audit Putaran 3 ---
import threading, hmac as _hmac, hashlib as _hl, base64 as _b64, struct as _st
# A3-D1: v1 konkuren -> satu 429 scan.busy
_res=[]
def _v1(): _res.append(req("POST","/api/v1/scan",{"url":"example.com"},hdr={"X-API-Key":key or ""})[0])
_th=[threading.Thread(target=_v1) for _ in range(2)]
[t.start() for t in _th]; [t.join() for t in _th]
ck("A3-D1: v1 konkuren satu ditolak busy", sorted(_res)==[200,429], str(_res))
# A3-D2: undangan tim menunggu persetujuan
st,_,t=req("POST","/api/auth/register",{"name":"Uji B","email":"ujib2@test.id","password":"KataSandiKuat123!"})
tokB=json.loads(t).get("token")
db=json.load(open(os.environ.get("SIAP_TEST_DB","/tmp/auditA/data/db.json")))
for u in db["users"]:
    if u["email"]=="ujib2@test.id": u["emailVerified"]=True
json.dump(db,open(os.environ.get("SIAP_TEST_DB","/tmp/auditA/data/db.json"),"w"))
st,_,t=req("POST","/api/team",{"name":"Tim Uji"},tokA)
st,_,t=req("POST","/api/team/invite",{"email":"ujib2@test.id","role":"anggota"},tokA)
ck("A3-D2: undangan terkirim",st==200,str(st))
st,_,t=req("GET","/api/team",tok=tokB); ck("A3-D2: belum jadi anggota sebelum terima",json.loads(t).get("team") is None)
st,_,t=req("GET","/api/team/invites",tok=tokB); _inv=json.loads(t).get("invites") or []
ck("A3-D2: undangan terlihat penerima",len(_inv)==1,str(st))
st,_,t=req("POST","/api/team/respond",{"teamId":_inv[0]["teamId"] if _inv else "x","accept":True},tokB)
st,_,t=req("GET","/api/team",tok=tokB); ck("A3-D2: anggota sesudah terima",json.loads(t).get("team") is not None)
# A3-D3: rahasia TOTP terenkripsi di db
st,_,t=req("POST","/api/auth/2fa/setup",{},tokB); _sec=json.loads(t).get("secret") or ""
_k=_b64.b32decode(_sec); _ctr=int(time.time())//30
_h=_hmac.new(_k,_st.pack(">Q",_ctr),_hl.sha1).digest(); _o=_h[-1]&15
_code=str(((_h[_o]&127)<<24|(_h[_o+1]&255)<<16|(_h[_o+2]&255)<<8|(_h[_o+3]&255))%1000000).zfill(6)
st,_,t=req("POST","/api/auth/2fa/enable",{"code":_code},tokB)
db=json.load(open(os.environ.get("SIAP_TEST_DB","/tmp/auditA/data/db.json")))
_ub=[u for u in db["users"] if u["email"]=="ujib2@test.id"][0]
ck("A3-D3: 2FA aktif + rahasia terenkripsi",st==200 and str(_ub.get("twofaSecret","")).startswith("enc:v1:"),str(st))
# A3-D4: bukti cookie publik teredaksi
st,_,t=req("POST","/api/scan/anon/start",{"url":"www.google.com","authorized":True})
_jid=json.loads(t).get("jobId"); _pid=None
for _ in range(40):
    time.sleep(3)
    st,_,t=req("GET","/api/scan/anon/job/"+str(_jid))
    _d=json.loads(t)
    if _d.get("status")=="selesai": _pid=_d.get("resultPublicId"); break
    if _d.get("status")=="gagal": break
_ev=""
if _pid:
    st,_,t=req("GET","/api/public/scans/"+_pid)
    for f in json.loads(t).get("findings",[]):
        if f.get("id") in ("cookie","cookiesamesite"): _ev+=(f.get("evidence") or "")+"\n"
ck("A3-D4: nilai cookie tidak bocor di bukti publik", bool(_pid) and not re.search(r"=[A-Za-z0-9_\-]{16,}",_ev) and ("•••" in _ev or _ev.strip()==""), str(_pid))
print(f"\nAUDIT PUTARAN 3 DINAMIS: {ok} lulus kumulatif, {fail} gagal")
print(f"\nTOTAL: {ok} lulus, {fail} gagal")
