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
def log_token(email, frag="verifikasi?token="):
    # Ambil token dari tautan yang dicatat server di log (mode tanpa penyedia email).
    # SIAP_TEST_LOG menunjuk berkas stdout server uji.
    try: txt=open(os.environ.get("SIAP_TEST_LOG","/tmp/audit4-base/server.log"),encoding="utf-8",errors="ignore").read()
    except Exception: return None
    toks=[m.group(1) for m in re.finditer(re.escape(email)+r"[^\n]*?"+re.escape(frag)+r"([0-9a-f]+)", txt)]
    return toks[-1] if toks else None
def verify_via_log(email):
    tk=log_token(email)
    if not tk: return 0
    st,_,_=req("POST","/api/auth/verify",{"token":tk})
    return st
# daftar pengguna uji
st,_,t=req("POST","/api/auth/register",{"name":"Uji A","email":"ujia@test.id","password":"KataSandiKuat123!"})
d=json.loads(t); tokA=d.get("token"); ck("daftar A",st==201,str(st))
ck("verifikasi A via tautan log", verify_via_log("ujia@test.id")==200)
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
st,_,t=req("POST","/api/auth/apikey",{"password":"KataSandiKuat123!"},tokA); key=json.loads(t).get("apiKey") or json.loads(t).get("key")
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
req("POST","/api/auth/register",{"name":"Uji Timing","email":"ujitiming@test.id","password":"KataSandiKuat123!"},hdr={"X-Forwarded-For":"8.8.4.4"})
ta=tm("tidakada@test.id"); tb=tm("ujitiming@test.id")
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
_rm=re.search(r'class="trendpt"[^>]*r="(\d+)"', _app); _r=int(_rm.group(1)) if _rm else 0
ck("A3: target sentuh tren adaptif (maks 46, min 20) + keyboard (P1-2/A5)", "Math.max(20,Math.min(46,spacing/2))" in _app and 'tabindex="0"' in _app and "data-tip" in _app)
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
ck("A3-D2: verifikasi B via tautan log", verify_via_log("ujib2@test.id")==200)
st,_,t=req("POST","/api/team",{"name":"Tim Uji"},tokA)
st,_,t=req("POST","/api/team/invite",{"email":"ujib2@test.id","role":"anggota"},tokA)
ck("A3-D2: undangan terkirim",st==200,str(st))
st,_,t=req("GET","/api/team",tok=tokB); ck("A3-D2: belum jadi anggota sebelum terima",json.loads(t).get("team") is None)
st,_,t=req("GET","/api/team/invites",tok=tokB); _inv=json.loads(t).get("invites") or []
ck("A3-D2: undangan terlihat penerima",len(_inv)==1,str(st))
st,_,t=req("POST","/api/team/respond",{"teamId":_inv[0]["teamId"] if _inv else "x","accept":True},tokB)
st,_,t=req("GET","/api/team",tok=tokB); ck("A3-D2: anggota sesudah terima",json.loads(t).get("team") is not None)
# A3-D3: rahasia TOTP terenkripsi di db
st,_,t=req("POST","/api/auth/2fa/setup",{"password":"KataSandiKuat123!"},tokB); _sec=json.loads(t).get("secret") or ""
_k=_b64.b32decode(_sec); _ctr=int(time.time())//30
_h=_hmac.new(_k,_st.pack(">Q",_ctr),_hl.sha1).digest(); _o=_h[-1]&15
_code=str(((_h[_o]&127)<<24|(_h[_o+1]&255)<<16|(_h[_o+2]&255)<<8|(_h[_o+3]&255))%1000000).zfill(6)
st,_,t=req("POST","/api/auth/2fa/enable",{"code":_code,"password":"KataSandiKuat123!"},tokB)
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
# --- Pemeriksaan tetap Audit Putaran 4 (2026-12-11) ---
_srv4 = pathlib.Path(__file__).resolve().parent.parent.joinpath("server.js").read_text(encoding="utf-8")
_swt4 = pathlib.Path(__file__).resolve().parent.parent.joinpath("public/sw.js").read_text(encoding="utf-8")
_pkg4 = json.loads(pathlib.Path(__file__).resolve().parent.parent.joinpath("package.json").read_text(encoding="utf-8"))
def _lum(hexc):
    hexc=hexc.lstrip("#"); r,g,b=[int(hexc[i:i+2],16)/255 for i in (0,2,4)]
    f=lambda c: c/12.92 if c<=0.03928 else ((c+0.055)/1.055)**2.4
    return 0.2126*f(r)+0.7152*f(g)+0.0722*f(b)
def _ratio(fg,bg):
    l1,l2=_lum(fg),_lum(bg); return (max(l1,l2)+0.05)/(min(l1,l2)+0.05)
ck("A4: versi seragam APP_VERSION=package=cache SW (F-12)", ('APP_VERSION = "'+_pkg4["version"]+'"') in _srv4 and ("siap-aman-v"+_pkg4["version"]) in _swt4)
ck("A4: SW terdaftar tingkat atas (P1-1)", "function registerSW()" in _app and "registerSW();" in _app and "serviceWorker.register" not in _app.split("function setLang(l)")[1].split("localStorage.setItem")[0])
_zm=int(re.search(r"\.modal\{[^}]*z-index:(\d+)", _idx).group(1)); _zb=int(re.search(r"\.bottomnav\{[^}]*z-index:(\d+)", _idx).group(1))
ck("A4: modal di atas nav bawah (P1-2)", _zm>_zb, f"{_zm}>{_zb}")
ck("A4: tombol Google lebar dinamis (P1-3)", "Math.min(320" in _app and "clientWidth" in _app and "width:320" not in _app)
_print4=_idx.split("@media print{body{background:#fff")[1].split("}}")[0]
ck("A4: cetak membuka details + palet terang (P1-4)", "beforeprint" in _app and ".filtrow" in _print4 and "display:none!important" in _print4 and ".st-lolos{color:#0d7a34!important}" in _print4 and "overflow:visible" in _print4)
ck("A4: kontras tombol terpilih & cetak AA (P2-2/P1-4)", _ratio("#ffffff","#0d7a34")>=4.5 and _ratio("#0d7a34","#ffffff")>=4.5 and _ratio("#b3261e","#ffffff")>=4.5 and _ratio("#8a5a00","#ffffff")>=4.5, str(round(_ratio("#ffffff","#0d7a34"),2)))
ck("A4: aria-pressed kelompok pilihan (P2-7)", _app.count("aria-pressed")>=10)
ck("A4: formulir semantik Enter (P2-9)", _app.count('<form id="f')>=6 and _app.count('type="submit"')>=6)
ck("A4: fokus rute sesudah render (P2-10)", ",350)" not in _app.split("async function route()")[1].split("function themePref")[0] and "_dispatch" in _app)
ck("A4: peta menu aktif induk (P2-3)", "navParent" in _app and '"/hasil":"/riwayat"' in _app)
ck("A4: tautan aksi 44px (P2-4)", _app.count('class="actlink"')>=4 and ".actlink{display:inline-flex;align-items:center;min-height:44px" in _idx)
ck("A4: storyhead membungkus (P2-5)", "flex-wrap:wrap" in _idx.split(".storyhead{")[1][:120])
ck("A4: chevron summary (P2-15)", "summary::after" in _idx)
ck("A4: delbox gulir + dialog bernama (P2-16)", "max-height:calc(100dvh - 32px);overflow:auto" in _idx and 'aria-labelledby="delTitle"' in _app and "prevFocus" in _app)
ck("A4: safe-area iOS (P2-14)", "viewport-fit=cover" in _idx and "safe-area-inset-top" in _idx)
ck("A4: closeBtn bernama (P2-18)", 'aria-label="${L("Tutup","Close")}"' in _app)
ck("A4: pubToggle render ulang badge (P2-11)", "badgeWrap" in _app and "badgeCardHtml(r.publicId)" in _app.split("pt.onchange")[1][:600])
ck("A4: pesan saringan kosong (P2-12)", "filtEmpty" in _app and "filtInfo" in _app)
ck("A4: status dinamis terumumkan (P2-13)", 'role="progressbar"' in _app and 'role="status"' in _app)
ck("A4: team/respond wajib verifikasi (F-01)", "needVerified(user)) return; // undangan" in _srv4)
ck("A4: Google gerbang 2FA + sub cocok (F-02)", "user.googleSub !== info.sub" in _srv4 and _srv4.split("/api/auth/google")[1].index("need2fa")>0)
ck("A4: 2FA wajib kata sandi + batas gagal-saja (F-03/A5-S5)", _srv4.count('ratePeek("2fa|" + user.id, 5, 15 * 60e3)')>=3 and _srv4.count('rateConsume("2fa|" + user.id)')>=4 and "twofaPendingExp" in _srv4)
ck("A4: XFF hop tepercaya + kuota anon global (F-04)", "TRUST_PROXY_HOPS" in _srv4 and "anon|global" in _srv4)
ck("A4: pembersihan bucket 24 jam (F-05)", "now - t < 86400e3" in _srv4)
ck("A4: IPv6 terpetakan dinormalisasi (F-06)", "0x2002" in _srv4 and "0xffff" in _srv4)
ck("A4: owner gagal-tertutup (F-07)", "!!oe && u.email===oe" in _srv4 and "db.users[0]" not in _srv4.split("function isOwner")[1][:200])
ck("A4: token lama dibatalkan (F-08)", "token lama dibatalkan" in _srv4 and "tautan reset lama dibatalkan" in _srv4)
ck("A4: kode pemulihan 80 bit scrypt (F-10)", "randomBytes(10)" in _srv4 and "await hashPassword(c)" in _srv4)
ck("A4: konflik ganti-email sebelum used (F-11)", _srv4.index("konflik diperiksa sebelum token ditandai terpakai") < _srv4.index("v.used = true;", _srv4.index("konflik diperiksa")))
print(f"\nAUDIT PUTARAN 4 STATIS: {ok} lulus kumulatif, {fail} gagal")

# --- Dinamis Audit Putaran 4 ---
# F-01: penerima belum terverifikasi tidak bisa menerima undangan
st,_,t=req("POST","/api/auth/register",{"name":"Uji C","email":"ujic@test.id","password":"KataSandiKuat123!"})
tokC=json.loads(t).get("token")
st,_,t=req("POST","/api/team/invite",{"email":"ujic@test.id","role":"anggota"},tokA)
ck("A4-F1: undangan ke C terkirim",st==200,str(st))
st,_,t=req("GET","/api/team/invites",tok=tokC); _invC=json.loads(t).get("invites") or []
st,_,t=req("POST","/api/team/respond",{"teamId":_invC[0]["teamId"] if _invC else "x","accept":True},tokC)
ck("A4-F1: terima undangan tanpa verifikasi ditolak 403",st==403,str(st))
st,_,t=req("GET","/api/team",tok=tokC); ck("A4-F1: C bukan anggota tim",json.loads(t).get("team") is None)
# F-03: 2FA setup/disable tanpa kata sandi ditolak; tebakan beruntun terkunci 429
st,_,t=req("POST","/api/auth/2fa/setup",{},tokB)
ck("A4-F3: setup 2FA tanpa kata sandi ditolak 401",st==401,str(st))
st,_,t=req("POST","/api/auth/2fa/disable",{"code":"000000"},tokB)
ck("A4-F3: disable 2FA tanpa kata sandi ditolak 401",st==401,str(st))
_seq=[]
for _i in range(4):
    st,_,t=req("POST","/api/auth/2fa/disable",{"code":"000000","password":"salah"},tokB); _seq.append(st)
ck("A4-F3: tebakan 2FA beruntun terkunci 429",429 in _seq,str(_seq))
# F-06: SSRF bentuk IPv6 terpetakan heksadesimal ditolak
for _tg in ["http://[::ffff:7f00:1]/","http://[::7f00:1]/","http://[0:0:0:0:0:ffff:7f00:1]/","http://[::ffff:127.0.0.1]/"]:
    st,_,t=req("POST","/api/scan/anon/start",{"url":_tg,"authorized":True})
    ck("A4-F6: SSRF "+_tg+" ditolak 400",st==400,str(st))
# F-09+F-10: pengguna D — pending terenkripsi, sesi lain dicabut saat enable, kode pemulihan 80 bit sekali pakai
st,_,t=req("POST","/api/auth/register",{"name":"Uji D","email":"ujid@test.id","password":"KataSandiKuat123!"})
tokD=json.loads(t).get("token"); verify_via_log("ujid@test.id")
st,_,t=req("POST","/api/auth/login",{"email":"ujid@test.id","password":"KataSandiKuat123!"})
tokD2=json.loads(t).get("token")
st,_,t=req("POST","/api/auth/2fa/setup",{"password":"KataSandiKuat123!"},tokD); _secD=json.loads(t).get("secret") or ""
db=json.load(open(os.environ.get("SIAP_TEST_DB","/tmp/auditA/data/db.json")))
_ud=[u for u in db["users"] if u["email"]=="ujid@test.id"][0]
ck("A4-F9: secret pending terenkripsi + kedaluwarsa",str(_ud.get("twofaPending","")).startswith("enc:v1:") and bool(_ud.get("twofaPendingExp")))
_kD=_b64.b32decode(_secD); _ctrD=int(time.time())//30
_hD=_hmac.new(_kD,_st.pack(">Q",_ctrD),_hl.sha1).digest(); _oD=_hD[-1]&15
_codeD=str(((_hD[_oD]&127)<<24|(_hD[_oD+1]&255)<<16|(_hD[_oD+2]&255)<<8|(_hD[_oD+3]&255))%1000000).zfill(6)
st,_,t=req("POST","/api/auth/2fa/enable",{"code":_codeD,"password":"KataSandiKuat123!"},tokD)
_recD=json.loads(t).get("recoveryCodes") or []
ck("A4-F10: kode pemulihan format 80 bit",bool(_recD) and bool(re.match(r"^[0-9A-F]{5}(-[0-9A-F]{5}){3}$",_recD[0])),str(_recD[:1]))
st,_,t=req("GET","/api/auth/me",tok=tokD2)
ck("A4-F9: sesi lain dicabut sesudah 2FA aktif",st==401,str(st))
st,_,t=req("POST","/api/auth/login",{"email":"ujid@test.id","password":"KataSandiKuat123!","code":_recD[0] if _recD else ""})
ck("A4-F10: masuk dengan kode pemulihan",st==200 and bool(json.loads(t).get("token")),str(st))
st,_,t=req("POST","/api/auth/login",{"email":"ujid@test.id","password":"KataSandiKuat123!","code":_recD[0] if _recD else ""})
ck("A4-F10: kode pemulihan pakai ulang ditolak",st==401,str(st))
# F-07: bukan pemilik tidak bisa unduh cadangan
st,_,t=req("GET","/api/admin/backup",tok=tokB)
ck("A4-F7: cadangan pemilik ditolak untuk bukan pemilik",st==403,str(st))
# F-11: token ganti-email tidak terbakar pada konflik 409
st,_,t=req("POST","/api/auth/change-email",{"newEmail":"bebas@test.id","password":"KataSandiKuat123!"},tokD)
_tkCE=log_token("bebas@test.id")
st,_,t=req("POST","/api/auth/register",{"name":"Uji E","email":"bebas@test.id","password":"KataSandiKuat123!"},hdr={"X-Forwarded-For":"8.8.8.8"})
tokE=json.loads(t).get("token")
st,_,t=req("POST","/api/auth/verify",{"token":_tkCE or ""})
ck("A4-F11: konfirmasi ganti-email konflik 409",st==409,str(st))
st,_,t=req("POST","/api/auth/delete-account",{"password":"KataSandiKuat123!"},tokE)
st,_,t=req("POST","/api/auth/verify",{"token":_tkCE or ""})
ck("A4-F11: token sama berhasil sesudah email bebas",st==200 and json.loads(t).get("changed")==True,str(st))
# F-08: token reset lama dibatalkan saat token baru terbit (terakhir: mengubah kata sandi B)
req("POST","/api/auth/forgot",{"email":"ujib2@test.id"})
_tkR1=None
for _ in range(30):
    _tkR1=log_token("ujib2@test.id","reset?token=")
    if _tkR1: break
    time.sleep(0.1)
req("POST","/api/auth/forgot",{"email":"ujib2@test.id"})
_tkR2=_tkR1
for _ in range(30):
    _tkR2=log_token("ujib2@test.id","reset?token=")
    if _tkR2 and _tkR2!=_tkR1: break
    time.sleep(0.1)
st,_,t=req("POST","/api/auth/reset",{"token":_tkR1 or "","password":"KataSandiBaru456!"})
ck("A4-F8: token reset lama ditolak",st==400,str(st))
st,_,t=req("POST","/api/auth/reset",{"token":_tkR2 or "","password":"KataSandiBaru456!"})
ck("A4-F8: token reset terbaru diterima",st==200,str(st))
print(f"\nAUDIT PUTARAN 4 DINAMIS: {ok} lulus kumulatif, {fail} gagal")

# ================= AUDIT PUTARAN 5: perjalanan pengguna + keamanan S-1..S-9 =================
import pathlib as _pl5
_app5 = _pl5.Path(__file__).resolve().parent.parent.joinpath("public/app.js").read_text(encoding="utf-8")
_idx5 = _pl5.Path(__file__).resolve().parent.parent.joinpath("public/index.html").read_text(encoding="utf-8")
_srv5 = _pl5.Path(__file__).resolve().parent.parent.joinpath("server.js").read_text(encoding="utf-8")
_swt5 = _pl5.Path(__file__).resolve().parent.parent.joinpath("public/sw.js").read_text(encoding="utf-8")
_pkg5 = json.loads(_pl5.Path(__file__).resolve().parent.parent.joinpath("package.json").read_text(encoding="utf-8"))
def _seg5(src, start, end=None):
    i = src.find(start)
    if i < 0: return ""
    j = src.find(end, i) if end else -1
    return src[i:j] if j > i else src[i:i+6000]
ck("A5-J1: anonProg sebelum tombol Periksa", _app5.index('id="anonProg"') < _app5.index('id="anonGo"'))
ck("A5-J1: kartu anon sebelum btnrow Mulai Gratis", _app5.index('id="fAnon"') < _app5.index('href="#/daftar">${t("mulaiGratis")}'))
ck("A5-J: scrollIntoView dipakai untuk keluaran", "scrollIntoView" in _app5 and "function scrollToEl" in _app5)
ck("A5-J5: Periksa menonaktifkan tombol saat kirim", 'busy($("go"),L("Memulai' in _seg5(_app5, "function viewPeriksa", "function viewMelacak"))
ck("A5-J5: bilah aksi hasil di bawah kartu skor", 'id="hasilActions"' in _seg5(_app5, "async function viewHasil", "async function viewRiwayat") and _seg5(_app5, "async function viewHasil", "async function viewRiwayat").index('id="hasilActions"') < _seg5(_app5, "async function viewHasil", "async function viewRiwayat").index("findingsBlock(r)"))
ck("A5-J5: saringan temuan lengket", "filtrow sticky" in _app5 and ".filtrow.sticky" in _idx5)
ck("A5-J2/J3: error menempel kolom", "insertAdjacentElement" in _seg5(_app5, "function setErr", "function focusErrField"))
ck("A5-J4: flash reset tampil di Masuk", "ok=reset" in _app5 and "Kata sandi berhasil diganti" in _app5)
ck("A5-J11: tombol 2FA pulih saat gagal", "doneBusy()" in _seg5(_app5, '$("btnTfaOn").onclick', "function viewAkun"))
ck("A5-J11: salin kode pemulihan ada", 'id="btnRecCopy"' in _app5 and 'id="btnSecretCopy"' in _app5)
ck("A5-J13: konfirmasi sebelum buat ulang kunci", "confirmDialog" in _seg5(_app5, "async function renderApiKey", "async function renderOwner"))
ck("A5-J9: toast kemajuan belajar", 'L("Tersimpan — ","Saved — ")' in _app5)
ck("A5-J8: jadwal baru disorot", 'classList.add("flash")' in _app5)
ck("A5-J6: aksi publik di bawah skor", 'id="pubCopyTop"' in _seg5(_app5, "async function viewPublic", "async function viewHasil"))
ck("A5-T1: warna navigasi menang spesifisitas", "nav.bottomnav a,nav.bottomnav a:visited{color:var(--navmuted)}" in _idx5)
ck("A5-T2: --line kontras non-teks", "--line:#5d6f61" in _idx5 and "--line:#7d8f83" in _idx5)
ck("A5-T3: pwmeter on3 terang", ".pwmeter i.on3{background:#7cb342}" in _idx5)
ck("A5-T4: KPI 128px", "minmax(128px,1fr)" in _idx5)
ck("A5-T5: tren radius adaptif", "Math.max(20,Math.min(46,spacing/2))" in _app5)
ck("A5-T6: 2FA+Kunci API di seksi Keamanan", _app5.index('id="twofaBox"') < _app5.index('sechead">${L("Preferensi"') and _app5.index('id="apiKeyBox"') < _app5.index('sechead">${L("Preferensi"'))
ck("A5-T7: Google tema+locale dinamis", "filled_black" in _app5 and "locale:LANG" in _app5)
ck("A5-T8: label EN menu bawah pendek", '"/dasbor":["Dasbor","Dash"]' in _app5 and '"/jadwal":["Jadwal","Sched."]' in _app5)
ck("A5-T9: versi seragam 1.18.1", _pkg5.get("version") == "1.18.1" and "siap-aman-v1.18.1" in _swt5 and 'APP_VERSION = "1.18.1"' in _srv5)
ck("A6-BK1: tombol cadangan pemilik hanya untuk pemilik", 'id="btnOwnerBackup"' in _app5 and "me.isOwner?`<div class=\"card\"><h3 style=\"margin-top:0\">${L(\"Cadangan pemilik\"" in _app5)
ck("A6-BK2: unduhan cadangan penuh berotorisasi", 'fetch("/api/admin/backup",{headers:token?{Authorization:"Bearer "+token}:{}})' in _app5 and 'a.download="siap-aman-cadangan-penuh.json"' in _app5)
ck("A5-S1: Google memeriksa lockout 2FA", 'ratePeek("google2fa|"' in _seg5(_srv5, "/api/auth/google", "/api/auth/lang"))
ck("A5-S2: baseUrl allowlist host", "APP_ALLOWED_HOSTS" in _seg5(_srv5, "function baseUrl", "function checkTurnstile"))
ck("A5-S7: API no-store", '"Cache-Control": "no-store"' in _srv5)
ck("A5-S8: scrub cadangan saat hapus akun", "scrubUserFromBackups(user.id)" in _srv5)
ck("A5-PQC: pertukaran kunci dilaporkan", "getEphemeralKeyInfo" in _srv5 and "pasca-kuantum" in _srv5)
ck("A5-SC081: nasihat umur sertifikat", "SC-081" in _srv5 and "47 hari Mar 2029" in _srv5)
ck("A5-GZIP: gzip+ETag statis", "gzipSync" in _srv5 and "if-none-match" in _srv5)
# Dinamis S-6: JSON rusak -> 400
st,_,t=req("POST","/api/auth/login",raw=b"{bukan json")
ck("A5-S6: JSON rusak -> 400 badJson", st==400 and "auth.badJson" in t, str(st))
# Dinamis S-7: header no-store
st,h,t=req("GET","/api/auth/me",tok=tokA)
ck("A5-S7: /api/auth/me no-store", st==200 and "no-store" in (h.get("Cache-Control") or ""), str(h.get("Cache-Control")))
ck("A5: me memuat scansThisMonth", "scansThisMonth" in t)
# Dinamis S-4: ekspor lengkap
st,_,t=req("GET","/api/auth/export",tok=tokA); _ex=json.loads(t)
ck("A5-S4: ekspor memuat jadwal/notifikasi/belajar/tim/sesi", all(k in _ex for k in ["akun","pemeriksaan","jadwal","notifikasi","progresBelajar","tim","sesi"]), str(sorted(_ex.keys())))
ck("A5-S4: ekspor tanpa hash token", "tokenHash" not in t and "passwordHash" not in t)
# Dinamis S-2: Host asing tidak masuk tautan reset di log
st,_,t=req("POST","/api/auth/forgot",{"email":"ujia@test.id"},hdr={"Host":"evil.example.com"})
_tkH=log_token("ujia@test.id","reset?token=")
try: _logtxt=open(os.environ.get("SIAP_TEST_LOG","/tmp/audit4-base/server.log"),encoding="utf-8",errors="ignore").read()
except Exception: _logtxt=""
ck("A5-S2: tautan reset bebas Host asing", "evil.example.com/#/reset" not in _logtxt)
# Dinamis learn: itemId sembarang ditolak
st,_,t=req("POST","/api/learn/progress",{"itemId":"ngawur-123","done":True},tokA)
ck("A5: learn itemId sembarang -> 400", st==400, str(st))
# Dinamis S-3+S-5: pengguna F — alur 2FA sah penuh tidak 429; ganti-email & hapus akun terkunci sesudah 5 gagal
st,_,t=req("POST","/api/auth/register",{"name":"Uji F","email":"ujif@test.id","password":"KataSandiKuat123!"},hdr={"X-Forwarded-For":"9.9.9.9"})
tokF=json.loads(t).get("token"); verify_via_log("ujif@test.id")
st,_,t=req("POST","/api/auth/2fa/setup",{"password":"KataSandiKuat123!"},tokF); _secF=json.loads(t).get("secret") or ""
_kF=_b64.b32decode(_secF); _ctrF=int(time.time())//30
_hF=_hmac.new(_kF,_st.pack(">Q",_ctrF),_hl.sha1).digest(); _oF=_hF[-1]&15
_codeF=str(((_hF[_oF]&127)<<24|(_hF[_oF+1]&255)<<16|(_hF[_oF+2]&255)<<8|(_hF[_oF+3]&255))%1000000).zfill(6)
st,_,t=req("POST","/api/auth/2fa/enable",{"code":_codeF,"password":"KataSandiKuat123!"},tokF)
ck("A5-S5: enable 2FA sah", st==200, str(st))
st,_,t=req("POST","/api/auth/2fa/disable",{"code":"000000","password":"KataSandiKuat123!"},tokF)
ck("A5-S5: disable kode salah ditolak (bukan 429)", st==400, str(st))
_ctrF2=int(time.time())//30+1
_hF2=_hmac.new(_kF,_st.pack(">Q",_ctrF2),_hl.sha1).digest(); _oF2=_hF2[-1]&15
_codeF2=str(((_hF2[_oF2]&127)<<24|(_hF2[_oF2+1]&255)<<16|(_hF2[_oF2+2]&255)<<8|(_hF2[_oF2+3]&255))%1000000).zfill(6)
st,_,t=req("POST","/api/auth/2fa/disable",{"code":_codeF2,"password":"KataSandiKuat123!"},tokF)
ck("A5-S5: alur 2FA sah penuh tidak terkunci 429", st==200, str(st))
_seqF=[]
for _i in range(6):
    st,_,t=req("POST","/api/auth/change-email",{"newEmail":"baru"+str(_i)+"@test.id","password":"salah"},tokF); _seqF.append(st)
ck("A5-S3: ganti-email sandi salah beruntun -> 429", 429 in _seqF, str(_seqF))
_seqF=[]
for _i in range(6):
    st,_,t=req("POST","/api/auth/delete-account",{"password":"salah"},tokF); _seqF.append(st)
ck("A5-S3: hapus akun sandi salah beruntun -> 429", 429 in _seqF, str(_seqF))
# S-8: hapus akun F (sandi benar; bucket delacct hanya menghitung gagal — 5 gagal di atas mengunci, jadi pakai pengguna G segar)
st,_,t=req("POST","/api/auth/register",{"name":"Uji G","email":"ujig@test.id","password":"KataSandiKuat123!"},hdr={"X-Forwarded-For":"9.9.9.8"})
tokG=json.loads(t).get("token"); verify_via_log("ujig@test.id")
st,_,t=req("POST","/api/auth/delete-account",{"password":"KataSandiKuat123!"},tokG)
ck("A5-S8: hapus akun G berhasil", st==200, str(st))
_dbpath=os.environ.get("SIAP_TEST_DB","/tmp/auditA/data/db.json")
_bak=open(_dbpath+".bak",encoding="utf-8",errors="ignore").read() if _pl5.Path(_dbpath+".bak").exists() else ""
ck("A5-S8: .bak bebas jejak pengguna terhapus", "ujig@test.id" not in _bak)
print(f"\nAUDIT PUTARAN 5: {ok} lulus kumulatif, {fail} gagal")

print(f"\nTOTAL: {ok} lulus, {fail} gagal")

# --- Pemeriksaan tetap penutup HP fisik (2026-12-12) ---
import pathlib as _pl6
_idx2 = _pl6.Path(__file__).resolve().parent.parent.joinpath("public/index.html").read_text(encoding="utf-8")
_app2 = _pl6.Path(__file__).resolve().parent.parent.joinpath("public/app.js").read_text(encoding="utf-8")
ck("P6: aplikasi terpasang tidak bisa di-zoom cubitan", "maximum-scale=1, user-scalable=no" in _idx2 and "touch-action:manipulation" in _idx2)
ck("P6: menu aktif halaman berquery (Hasil->Riwayat)", '.split("?")[0]' in _app2 and '"/hasil":"/riwayat"' in _app2)
ck("P6: label menu tak aktif netral", "--navmuted:#59625c" in _idx2 and "nav.bottomnav a,nav.bottomnav a:visited{color:var(--navmuted)}" in _idx2)
ck("P6: judul tidak tertutup bilah atas lengket", "h1,h2{scroll-margin-top:88px}" in _idx2)
print(f"\nPENUTUP HP FISIK: {ok} lulus kumulatif, {fail} gagal")
ck("P6: kirim formulir menunggu token anti-bot", "function tsBelumSiap" in _app2 and _app2.count("tsBelumSiap(\"")>=3)
ck("P6: token anti-bot ditangkap callback + kedaluwarsa reset sendiri", "tsTokenVal" in _app2 and "expired-callback" in _app2 and "turnstile.reset(tsWidgetId)" in _app2)
ck("P6: tombol hapus di halaman Hasil", "delHasil" in _app2 and "Hapus hasil ini" in _app2)

# --- Pemeriksaan tetap audit putaran 6 (skill tambahan, 2026-12-12) ---
_srv6 = _pl6.Path(__file__).resolve().parent.parent.joinpath("server.js").read_text(encoding="utf-8")
_idx6 = _pl6.Path(__file__).resolve().parent.parent.joinpath("public/index.html").read_text(encoding="utf-8")
_dock6 = _pl6.Path(__file__).resolve().parent.parent.joinpath("Dockerfile").read_text(encoding="utf-8")
_read6 = _pl6.Path(__file__).resolve().parent.parent.joinpath("README.md").read_text(encoding="utf-8")
ck("P7: email maksimal 254 karakter", _srv6.count("em.length<=254")==3)
ck("P7: endpoint /health + status jujur", '"/health"' in _srv6 and "recentErrors" in _srv6 and '"terganggu"' in _srv6 and "lastBackupAt" in _srv6)
ck("P7: simpan db gagal terlihat + izin 600", "dbSaveOk" in _srv6 and "0o600" in _srv6)
ck("P7: schemaVersion + learnProgress bawaan", "schemaVersion: 1" in _srv6 and "learnProgress: {}" in _srv6)
ck("P7: shutdown anggun SIGTERM", "gracefulShutdown" in _srv6 and "SIGTERM" in _srv6)
ck("P7: jadwal masuk batas konkurensi", _srv6.count("scanJobs.set(job.id, job)")>=4)
ck("P7: cadangan tidak ditimpa db kosong", "tidak ditimpa" in _srv6)
ck("P7: email HTML + teks", "emailHtml" in _srv6 and "htmlContent" in _srv6)
ck("P7: tautan rahasia hanya mode tanpa penyedia", _srv6.count("!process.env.BREVO_API_KEY && !process.env.RESEND_API_KEY")>=2)
ck("P7: metadata SEO lengkap", "application/ld+json" in _idx6 and "twitter:image" in _idx6 and "og:image:alt" in _idx6 and 'media="(prefers-color-scheme: light)"' in _idx6)
ck("P7: Dockerfile Node 22 + healthcheck + DATA_DIR", "node:22-alpine" in _dock6 and "HEALTHCHECK" in _dock6 and "DATA_DIR=/data" in _dock6)
ck("P7: README jujur (pemilik gagal-tertutup, runbook)", "gagal-tertutup" in _read6 and "Runbook insiden" in _read6 and "logo-wordmark.webp" in _read6)
st,_,t=req("GET","/health")
ck("P7: /health hidup", st==200 and json.loads(t).get("ok")==True, str(st))
st,_,t=req("GET","/api/status")
_d6=json.loads(t)
ck("P7: /api/status memuat recentErrors+dbBytes", st==200 and "recentErrors" in _d6 and "dbBytes" in _d6, str(st))
st,_,t=req("POST","/api/auth/register",{"name":"Panjang","email":"a"*500+"@test.id","password":"KataSandiKuat123!"},hdr={"X-Forwarded-For":"7.7.7.7"})
ck("P7: email 500 karakter ditolak", st==400, str(st))
print(f"\nAUDIT PUTARAN 6: {ok} lulus kumulatif, {fail} gagal")

# --- Pemeriksaan tetap audit putaran 6b (temuan skill keamanan/web) ---
ck("P8: pemilik wajib email terverifikasi", "u.emailVerified!==false" in _srv6)
ck("P8: admin tidak mengangkat admin", "Hanya pemilik tim yang bisa mengangkat admin" in _srv6)
ck("P8: kunci API step-up + cabut saat sandi berubah", _srv6.count("delete user.apiKeyHash")>=2 and "Kunci API hanya dibuat" in _srv6)
ck("P8: kebijakan sandi server = klien", "pwScoreServer" in _srv6)
ck("P8: SW cangkang hanya beranda ok", 'url.pathname === "/"' in _pl6.Path(__file__).resolve().parent.parent.joinpath("public/sw.js").read_text(encoding="utf-8"))
ck("P8: noscript + color-scheme", "<noscript>" in _idx6 and "color-scheme" in _idx6)
st,_,t=req("POST","/api/auth/apikey",{"password":"salah"},tokA)
ck("P8: buat kunci API sandi salah ditolak", st==401, str(st))
st,_,t=req("POST","/api/auth/register",{"name":"Lemah","email":"lemah@test.id","password":"abcdefgh"},hdr={"X-Forwarded-For":"7.7.7.8"})
ck("P8: kata sandi lemah ditolak server", st==400, str(st))
print(f"\nAUDIT PUTARAN 6B: {ok} lulus kumulatif, {fail} gagal")
