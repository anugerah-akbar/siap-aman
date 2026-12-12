const $=(id)=>document.getElementById(id);
let lastFocus=null;
function openLogout(){ lastFocus=document.activeElement; const m=document.getElementById("logoutModal"); m.classList.add("open"); const b=document.getElementById("logoutNo"); if(b) b.focus(); }
function closeLogout(){ document.getElementById("logoutModal").classList.remove("open"); if(lastFocus&&lastFocus.focus) lastFocus.focus(); }
document.addEventListener("keydown",(e)=>{ const m=document.getElementById("logoutModal"); if(!m||!m.classList.contains("open")) return; if(e.key==="Escape"){ closeLogout(); return; } if(e.key==="Tab"){ const els=[...m.querySelectorAll("button")].filter(x=>!x.disabled); if(!els.length) return; const first=els[0],last=els[els.length-1]; if(e.shiftKey&&document.activeElement===first){ e.preventDefault(); last.focus(); } else if(!e.shiftKey&&document.activeElement===last){ e.preventDefault(); first.focus(); } } });
document.addEventListener("click",(e)=>{ const nav=e.target.closest("[data-nav]"); if(nav){ location.hash=nav.dataset.nav; return; } const lo=e.target.closest("[data-open-logout]"); if(lo){ openLogout(); return; } if(e.target.id==="logoutModal"){ closeLogout(); return; } const tip=e.target.closest("[data-tip]"); if(tip){ const el=document.getElementById(tip.dataset.tip); if(el) el.textContent=tip.dataset.tiptext||""; } });
const app=$("app");
let token=localStorage.getItem("siap_token")||"";
let APPVER=(document.querySelector('meta[name="app-version"]')||{}).content||"1.17.18";
let CFG={};
fetch("/api/config").then(r=>r.json()).then(c=>{ CFG=c||{}; if(c&&c.version){ APPVER=c.version; renderChrome(); } }).catch(()=>{});
let me=null;
let pollTimer=null;

async function api(path,opts={}){
  let r;
  try{ r=await fetch(path,{method:opts.method||"GET",headers:{"Content-Type":"application/json",...(token?{Authorization:"Bearer "+token}:{})},body:opts.body?JSON.stringify(opts.body):undefined}); }
  catch{ throw new Error(LANG==="en"?"Connection problem. Check your internet and try again.":"Koneksi bermasalah. Periksa internetmu lalu coba lagi."); }
  const data=await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(errT(data.error||"Terjadi kesalahan", data.code));
  return data;
}
function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function toast(msg,bad){ const old=document.querySelector(".toast"); if(old) old.remove(); const d=document.createElement("div"); d.className="toast"+(bad?" bad":""); d.setAttribute("role","status"); d.textContent=msg; document.body.appendChild(d); setTimeout(()=>d.remove(),4200); }
function busy(btn,label){ if(!btn) return ()=>{}; const old=btn.textContent; btn.disabled=true; if(label) btn.textContent=label; return ()=>{ btn.disabled=false; btn.textContent=old; }; }
function scrollToEl(el){ if(el&&el.scrollIntoView) el.scrollIntoView({block:"nearest",behavior:"smooth"}); }
async function copyText(txt,okMsg){ try{ await navigator.clipboard.writeText(txt); toast(okMsg||L("Tersalin.","Copied.")); return true; }catch{ toast(L("Penyalinan otomatis ditolak peramban. Salin manual dari kolomnya.","Automatic copy was blocked by the browser. Copy manually from the field."),true); return false; } }
function trapFocus(bg){ bg.addEventListener("keydown",e=>{ if(e.key!=="Tab") return; const els=[...bg.querySelectorAll("button,input,a[href],[tabindex]")].filter(x=>!x.disabled&&x.offsetParent!==null); if(!els.length) return; const first=els[0],last=els[els.length-1]; if(e.shiftKey&&document.activeElement===first){ e.preventDefault(); last.focus(); } else if(!e.shiftKey&&document.activeElement===last){ e.preventDefault(); first.focus(); } }); }
function confirmDialog(msg){ return new Promise(res=>{ const prevFocus=document.activeElement; const bg=document.createElement("div"); bg.className="modalbg"; bg.innerHTML=`<div class="delbox" role="dialog" aria-modal="true" aria-label="${L("Konfirmasi","Confirmation")}"><p style="margin-top:0">${esc(msg)}</p><div class="btnrow"><button class="ghost" id="cfNo">${L("Batal","Cancel")}</button><button class="danger" id="cfYes">${L("Ya, lanjutkan","Yes, continue")}</button></div></div>`; document.body.appendChild(bg); trapFocus(bg); const done=v=>{ bg.remove(); if(prevFocus&&prevFocus.focus) prevFocus.focus(); res(v); }; bg.querySelector("#cfNo").onclick=()=>done(false); bg.querySelector("#cfYes").onclick=()=>done(true); bg.addEventListener("click",e=>{ if(e.target===bg) done(false); }); bg.addEventListener("keydown",e=>{ if(e.key==="Escape") done(false); }); bg.querySelector("#cfNo").focus(); }); }
function errHtml(e){ return `<div class="card"><p class="err" role="alert" style="margin-top:0">${esc(e.message)}</p><button class="ghost" data-retry="1">${L("Coba lagi","Try again")}</button></div>`; }

// ---------- Ikon vektor SIAP Aman (satu set, konsisten) ----------
const ICONS={
  check:'<path d="M20 6 9 17l-5-5"/>',
  x:'<path d="M18 6 6 18M6 6l12 12"/>',
  alert:'<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
  info:'<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
  shield:'<path d="M12 22s8-3.6 8-10V5l-8-3-8 3v7c0 6.4 8 10 8 10z"/><path d="m9 11.5 2 2 4-4.5"/>',
  lock:'<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  file:'<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M9 13h6M9 17h6"/>',
  chart:'<path d="M3 3v18h18"/><path d="m7 14 4-4 3 3 5-6"/>',
  clock:'<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
  download:'<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5M12 15V3"/>',
  search:'<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>',
  award:'<circle cx="12" cy="8" r="6"/><path d="M15.5 13 17 22l-5-3-5 3 1.5-9"/>',
  globe:'<circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 0 20 15.3 15.3 0 0 1 0-20z"/>',
  news:'<path d="M4 22h16a2 2 0 0 0 2-2V4a2 2 0 0 0-2-2H8a2 2 0 0 0-2 2v16a2 2 0 0 1-4 0V9"/><path d="M18 14h-8M15 18h-5M10 6h8v4h-8z"/>'
};
function ic(name,size){ return `<svg class="ic" ${size?`style="width:${size}px;height:${size}px"`:''} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name]||""}</svg>`; }
function statusIc(status){ return ic(status==="lolos"?"check":status==="gagal"?"x":status==="peringatan"?"alert":"info"); }

// ---------- Bahasa (ID/EN) ----------
const I18N={
 id:{dasbor:"Dasbor",pemeriksa:"Pemeriksa",jadwal:"Jadwal",riwayat:"Riwayat",program:"Program",belajar:"Belajar",kisah:"Kisah Nyata",bantuan:"Bantuan",akun:"Akun",beranda:"Beranda",harga:"Harga",masuk:"Masuk",daftar:"Daftar",periksaSitus:"+ Periksa Situs",skorTerakhir:"Skor lapisan standar terakhir",temuanTinggi:"Temuan tingkat tinggi",bulanIni:"Pemeriksaan bulan ini",totalPeriksa:"Total pemeriksaan",trenSkor:"Tren skor",temuanTerakhir:"Temuan pemeriksaan terakhir",periksaTerbaru:"Pemeriksaan terbaru",hasil:"Hasil Pemeriksaan",detail:"Detail pemeriksaan",unduhPdf:"Unduh PDF",unduhWord:"Unduh Word",cetak:"Cetak",salin:"Salin laporan",periksaLain:"Periksa situs lain",sedang:"Sedang Memeriksa",batalkan:"Batalkan pemeriksaan",selesai:"selesai",akunSaya:"Akun Saya",bahasa:"Language",jadwalJudul:"Jadwal Pemeriksaan",tim:"Tim Saya",status:"Status Layanan",lolos:"Lolos",gagal:"Gagal",peringatan:"Peringatan",info:"Info",tingkat:"tingkat",bukti:"Bukti teknis",dampak:"Dampak & cara perbaikan",perubahan:"Perubahan dari pemeriksaan sebelumnya",baru:"BARU",diperbaiki:"DIPERBAIKI",detailTls:"Detail Sertifikat & TLS",mulaiGratis:"Mulai Gratis",lihatContoh:"Lihat Contoh Laporan",kenapa:"Kenapa SIAP Aman",caraKerja:"Cara kerja",masukJudul:"Masuk ke akunmu",masukGoogle:"Masuk dengan Google",atauEmail:"atau email + kata sandi",lupa:"Lupa kata sandi?",belumAkun:"Belum punya akun?",sudahAkun:"Sudah punya akun?",daftarJudul:"Buat akun gratis",periksaSekarang:"Periksa sekarang",alamatSitus:"Alamat situs",riwayatJudul:"Riwayat Pemeriksaan",programJudul:"Info Lomba & Program Indonesia",bantuanJudul:"Pusat Bantuan",hargaJudul:"Paket Harga",notif:"Pemberitahuan",kunciApi:"Kunci API",buatKunci:"Buat Kunci Baru",salinKunci:"Salin Kunci",hapusKunci:"Hapus Kunci",tambahJadwal:"Tambah Jadwal",simpanJadwal:"Simpan Jadwal",undang:"Undang Anggota",buatTim:"Buat Tim",periksaTim:"Pemeriksaan Tim",sentuhTitik:"Sentuh titik untuk melihat skornya"},
 en:{dasbor:"Dashboard",pemeriksa:"Scanner",jadwal:"Schedules",riwayat:"History",program:"Programs",belajar:"Learn",kisah:"Real Stories",bantuan:"Help",akun:"Account",beranda:"Home",harga:"Pricing",masuk:"Log in",daftar:"Sign up",periksaSitus:"+ Scan a Site",skorTerakhir:"Latest standard-layer score",temuanTinggi:"High-severity findings",bulanIni:"Scans this month",totalPeriksa:"Total scans",trenSkor:"Score trend",temuanTerakhir:"Latest scan findings",periksaTerbaru:"Recent scans",hasil:"Scan Results",detail:"Scan details",unduhPdf:"Download PDF",unduhWord:"Download Word",cetak:"Print",salin:"Copy report",periksaLain:"Scan another site",sedang:"Scanning",batalkan:"Cancel scan",selesai:"done",akunSaya:"My Account",bahasa:"Language",jadwalJudul:"Scan Schedules",tim:"My Team",status:"Service Status",lolos:"Pass",gagal:"Fail",peringatan:"Warning",info:"Info",tingkat:"severity",bukti:"Technical evidence",dampak:"Impact & fix",perubahan:"Changes since previous scan",baru:"NEW",diperbaiki:"FIXED",detailTls:"Certificate & TLS Details",mulaiGratis:"Start Free",lihatContoh:"View Sample Report",kenapa:"Why SIAP Aman",caraKerja:"How it works",masukJudul:"Log in to your account",masukGoogle:"Sign in with Google",atauEmail:"or email + password",lupa:"Forgot password?",belumAkun:"No account yet?",sudahAkun:"Already have an account?",daftarJudul:"Create a free account",periksaSekarang:"Scan now",alamatSitus:"Site address",riwayatJudul:"Scan History",programJudul:"Indonesian Programs & Competitions",bantuanJudul:"Help Center",hargaJudul:"Pricing",notif:"Notifications",kunciApi:"API Key",buatKunci:"Create New Key",salinKunci:"Copy Key",hapusKunci:"Delete Key",tambahJadwal:"Add Schedule",simpanJadwal:"Save Schedule",undang:"Invite Member",buatTim:"Create Team",periksaTim:"Team Scans",sentuhTitik:"Tap a point to see its score"}
};
let LANG=localStorage.getItem("siap_lang")||"id";
function t(k){ return (I18N[LANG]&&I18N[LANG][k])||I18N.id[k]||k; }
function L(id,en){ return LANG==="en"?en:id; }
function safeUrl(u){ const t=String(u||""); return /^https?:\/\//i.test(t)?t:"#"; }
function dts(x){ try{ return new Intl.DateTimeFormat(LANG==="en"?"en-GB":"id-ID",{day:"numeric",month:"short",year:"numeric",hour:"2-digit",minute:"2-digit",hour12:false}).format(new Date(x)); }catch{ return new Date(x).toLocaleString(LANG==="en"?"en-GB":"id-ID"); } }
function dtd(x){ try{ return new Intl.DateTimeFormat(LANG==="en"?"en-GB":"id-ID",{day:"numeric",month:"short",year:"numeric"}).format(new Date(x)); }catch{ return new Date(x).toLocaleDateString(LANG==="en"?"en-GB":"id-ID"); } }
function sevL(sv){ return LANG==="en"?({tinggi:"high",sedang:"medium",rendah:"low"}[sv]||sv):sv; }
function planL(p){ return p==="pro"?"Pro":L("Gratis","Free"); }
function gradeL(score){ return score>=90?L("aman","safe"):score>=70?L("cukup, masih ada celah","fair, gaps remain"):L("lemah","weak"); }
function fDetail(f){ return locDates(LANG==="en"?(f.detailEn||f.detail):f.detail); }
function fImpact(f){ return LANG==="en"?(f.impactEn||f.impact):f.impact; }
function fFix(f){ return LANG==="en"?(f.fixEn||f.fix):f.fix; }
function locTgl(v){ const d=new Date(v); if(isNaN(d)) return locDates(v); try{ return d.toLocaleDateString(LANG==="en"?"en-GB":"id-ID",{day:"numeric",month:"short",year:"numeric",timeZone:"UTC"}); }catch{ return locDates(v); } }
function locDates(v){ return String(v||"").replace(/\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{1,2}) [\d:]+ (\d{4}) GMT/g,(m,mo,dd,y)=>LANG==="en"?mo+" "+dd+", "+y:dd+" "+mo+" "+y); }
function fEv(f){ return locDates(LANG==="en"?(f.evidenceEn||f.evidence):f.evidence); }
function chTitle(x){ if(typeof x==="string") return x; return LANG==="en"?(x.titleEn||x.title):x.title; }
const ERR_EN={"Terjadi kesalahan":"Something went wrong","Email atau kata sandi salah.":"Wrong email or password.","Silakan masuk dulu.":"Please log in first.","Kata sandi minimal 8 karakter.":"Password must be at least 8 characters.","Tautan reset tidak berlaku atau sudah kedaluwarsa.":"The reset link is invalid or expired.","Email sudah terdaftar.":"Email already registered.","Nama dan email wajib diisi.":"Name and email are required.","Format email tidak valid.":"Invalid email format.","Kata sandi lama salah.":"Old password is wrong.","Email baru sama dengan email sekarang.":"The new email is the same as the current one.","Email baru sudah dipakai akun lain.":"The new email is already used by another account.","Tautan konfirmasi tidak berlaku atau sudah kedaluwarsa.":"The confirmation link is invalid or expired.","Tunggu sebentar sebelum meminta tautan baru.":"Please wait before requesting a new link.","Kode 2FA salah.":"Wrong 2FA code.","Kode 2FA diperlukan.":"2FA code required.","Terlalu banyak percobaan masuk. Coba lagi nanti.":"Too many login attempts. Try again later.","Verifikasi anti-bot gagal. Coba lagi.":"Anti-bot verification failed. Try again.","Alamat situs tidak valid.":"Invalid site address.","Centang pernyataan izin dulu.":"Please tick the authorization statement first.","Batas paket Gratis bulan ini sudah tercapai (10 pemeriksaan). Naik ke Pro untuk tanpa batas.":"Free plan monthly limit reached (10 scans). Upgrade to Pro for unlimited scans.","Batas paket Gratis bulan ini tercapai.":"Free plan monthly limit reached.","Paket Gratis maksimal 1 jadwal. Naik ke Pro untuk jadwal tanpa batas.":"Free plan allows 1 schedule. Upgrade to Pro for unlimited schedules.","Pemeriksaan tidak ditemukan.":"Scan not found.","Jadwal tidak ditemukan.":"Schedule not found.","Tim tidak ditemukan.":"Team not found.","Kamu sudah tergabung dalam tim.":"You are already in a team.","Hanya pemilik/admin yang bisa mengundang.":"Only the owner/admin can invite.","Anggota tidak ditemukan.":"Member not found.","Pemilik tidak bisa dikeluarkan.":"The owner cannot be removed.","Kunci API tidak valid.":"Invalid API key.","Masuk dengan Google belum diaktifkan di server.":"Google sign-in is not enabled on the server yet.","Token Google tidak valid.":"Invalid Google token.","Pemeriksaan gagal: ":"Scan failed: ","situs tidak merespons":"the site did not respond","Bila email terdaftar, tautan reset sudah dikirim. Tautan berlaku 1 jam.":"If the email is registered, a reset link has been sent. The link is valid for 1 hour.","mode-catatan":"log mode","belum-ada-pemeriksaan":"no scans yet"};
const ERR_CODE_EN={"auth.needLogin":"Please log in first.","auth.badCreds":"Wrong email or password.","auth.locked":"Too many login attempts. Try again in 15 minutes.","auth.rate":"Too many attempts from this network. Try again later.","auth.weakPw":"Password must be 8–128 characters.","auth.breachedPw":"This password has appeared in data breaches. Choose a different password.","auth.emailTaken":"Email already registered. Please log in.","auth.badEmail":"Name and a valid email are required.","auth.turnstile":"Anti-bot verification failed. Reload the page and try again.","auth.resetInvalid":"The reset link is invalid or expired.","auth.2faBad":"Wrong 2FA code.","auth.needVerify":"Confirm your email first before using this feature. Use the confirmation link in your email or request a new one in My Account.","auth.googleBad":"Invalid Google credential.","auth.googleConflict":"This email is registered with a password but not confirmed yet. Log in with your password and confirm the email, or reset the password.","auth.forbidden":"Platform owner only.","scan.badTarget":"Invalid site address.","scan.blockedTarget":"That address points to a private/internal network or is unregistered, so it cannot be scanned.","scan.needConsent":"Please tick the authorization statement first: the site is yours or within an official program's scope.","scan.busy":"Another scan is still running. Wait for it to finish.","scan.rate":"Too many scans this hour. Take a short break.","generic":"Something went wrong on the server. Try again later."};
function errT(m,code){ if(typeof LANG==="undefined"||LANG!=="en"||!m) return m; if(code&&ERR_CODE_EN[code]) return ERR_CODE_EN[code]; let out=m; for(const k of Object.keys(ERR_EN)) out=out.split(k).join(ERR_EN[k]); if(out===m&&/[\u00e0-\u00ff]|\b(kata|email sudah|tidak|gagal|periksa|situs|tautan|kode|paket|batas|masuk|daftar|jadwal|tim|kunci|berkas|halaman|server|kesalahan)\b/i.test(m)) return "Something went wrong. Please try again."; return out; }
function setLang(l){ LANG=l==="en"?"en":"id"; document.documentElement.lang=LANG;
/* Penawaran pasang dibiarkan ke Chrome (menu/bilah peramban), tanpa tombol di aplikasi. */
/* Turnstile mengikuti tema lewat applyTheme */

localStorage.setItem("siap_lang",LANG); if(token) api("/api/auth/lang",{method:"POST",body:{lang:LANG}}).catch(()=>{}); route(); }
const FINDING_EN={https:"HTTPS Connection",redirect:"HTTP to HTTPS Redirect",tls:"TLS Certificate",tlsold:"TLS Versions",tlscipher:"TLS Cipher",hsts:"Strict-Transport-Security (HSTS)",csp:"Content-Security-Policy (CSP)",clickjacking:"Clickjacking Protection",xcto:"X-Content-Type-Options",referrer:"Referrer-Policy",permissions:"Permissions-Policy",techleak:"Technology Version Leak",cookie:"Cookie Security",securitytxt:"security.txt File",dkim:"DKIM (Email Signing)",mtasts:"MTA-STS (Forced Email Encryption)",tlsrpt:"TLS-RPT (Email Encryption Reporting)",jslib:"JavaScript Libraries",blacklist:"Malware & Phishing Blacklists"};
function fTitle(f){ return LANG==="en"?(f.titleEn||FINDING_EN[f.id]||f.title):f.title; }
function renderChrome(){
  document.title=L("SIAP Aman — Pemeriksa Keamanan Web","SIAP Aman — Web Security Checker");
  const md=document.querySelector('meta[name="description"]'); if(md) md.setAttribute("content",L("Pemeriksa keamanan web lapisan standar: hingga 41 pemeriksaan pasif, skor jujur, laporan dwibahasa.","Standard-layer web security checker: up to 41 passive checks, honest score, bilingual reports."));
  const nv=$("nav"); if(nv) nv.setAttribute("aria-label",L("Navigasi utama","Main navigation"));
  const bnv=$("bottomNav"); if(bnv) bnv.setAttribute("aria-label",L("Navigasi utama","Main navigation"));
  document.title=L("SIAP Aman — Pemeriksa Keamanan Web","SIAP Aman — Web Security Scanner");
  document.documentElement.style.setProperty("--printfoot", JSON.stringify(L("SIAP Aman — Laporan Pemeriksaan Keamanan Web · Halaman ","SIAP Aman — Web Security Scan Report · Page ")));
  document.documentElement.style.setProperty("--printof", JSON.stringify(L(" dari "," of ")));
  const tb=$("themeBtn"); if(tb){ tb.title=L("Ganti tema","Switch theme"); tb.setAttribute("aria-label",L("Ganti tema gelap atau terang","Switch dark or light theme")); }
  const lb=$("langBtn"); if(lb){ lb.innerHTML=LANG==="en"?'<span class="dim">ID</span> · EN':'ID · <span class="dim">EN</span>'; lb.title=L("Ganti bahasa","Switch language"); if(!lb.dataset.bound){ lb.dataset.bound="1"; lb.onclick=()=>setLang(LANG==="en"?"id":"en"); } }
  const f=document.querySelector("footer"); if(f) f.innerHTML=`SIAP Aman · v${APPVER}<br><a href="#/tentang">${L("Tentang","About")}</a> · <a href="#/syarat">${L("Syarat Layanan","Terms of Service")}</a> · <a href="#/privasi">${L("Kebijakan Privasi","Privacy Policy")}</a> · <a href="#/kontak">${L("Kontak","Contact")}</a><br><span class="footnav"><a href="#/status">${L("Status Layanan","Service Status")}</a> · <a href="#/bantuan">${L("Bantuan","Help")}</a> · <a href="#/program">${L("Program & Lomba","Programs & Competitions")}</a></span><br>© 2026 SIAP — Sistem Informasi Akbar Platform`;
  const lm=$("logoutModal"); if(lm) lm.innerHTML=`<div class="box" role="dialog" aria-modal="true" aria-labelledby="logoutTitle"><h3 style="margin-top:0" id="logoutTitle">${L("Keluar dari akun?","Log out of your account?")}</h3><p class="muted">${L("Kamu harus masuk lagi untuk memakai SIAP Aman.","You will need to log in again to use SIAP Aman.")}</p><button class="danger" id="logoutYes">${L("Ya, Keluar","Yes, Log Out")}</button><div style="height:8px"></div><button class="ghost" id="logoutNo">${L("Batal","Cancel")}</button></div>`;
  const lo=$("logoutNo"), ly=$("logoutYes");
  if(lo) lo.onclick=()=>closeLogout();
  if(ly) ly.onclick=async()=>{ await api("/api/auth/logout",{method:"POST"}).catch(()=>{}); token=""; localStorage.removeItem("siap_token"); me=null; $("logoutModal").classList.remove("open"); location.hash="#/"; };
}
function renderNav(){
  renderChrome();
  const onPublic=/^\/r\//.test(location.pathname)&&!location.hash;
  const path=onPublic?"":((location.hash.replace("#","")||"/").split("?")[0]);
  const navParent={"/hasil":"/riwayat","/melacak":"/periksa","/tim":"/akun","/program":"/belajar","/bantuan":"/akun","/harga":"/akun","/status":"/dasbor","/tentang":"/akun","/contoh":"/periksa","/syarat":"/akun","/privasi":"/akun","/kontak":"/akun","/verifikasi":"/akun","/periksa-email":"/akun","/lupa":"/masuk","/reset":"/masuk"};
  const navHrefs=me?["/dasbor","/periksa","/jadwal","/riwayat","/program","/belajar","/kisah","/bantuan","/akun"]:["/","/harga","/belajar","/kisah","/bantuan","/status","/masuk","/daftar"];
  const activeHref=navHrefs.includes(path)?path:(path==="/"?(me?"/dasbor":"/"):(navParent[path]||path));
  const item=(href,label)=>`<a href="#${href}" class="${activeHref===href?"on":""}" ${activeHref===href?'aria-current="page"':""}>${label}</a>`;
  $("nav").innerHTML = me
    ? item("/dasbor",t("dasbor"))+item("/periksa",t("pemeriksa"))+item("/jadwal",t("jadwal"))+item("/riwayat",t("riwayat"))+item("/program",t("program"))+item("/belajar",t("belajar"))+item("/kisah",t("kisah"))+item("/bantuan",t("bantuan"))+item("/akun",t("akun"))
    : item("/",t("beranda"))+item("/harga",t("harga"))+item("/belajar",t("belajar"))+item("/kisah",t("kisah"))+item("/bantuan",t("bantuan"))+item("/status",t("status"))+item("/masuk",t("masuk"))+item("/daftar",t("daftar"));
  const bn=$("bottomNav"); if(bn){ const items=me?[["/dasbor",t("dasbor")],["/periksa",t("pemeriksa")],["/belajar",t("belajar")],["/kisah",t("kisah")],["/jadwal",t("jadwal")],["/riwayat",t("riwayat")],["/akun",t("akun")]]:[["/",t("beranda")],["/belajar",t("belajar")],["/kisah",t("kisah")],["/harga",t("harga")],["/bantuan",t("bantuan")],["/masuk",t("masuk")]]; const bnShort={"/dasbor":["Dasbor","Dash"],"/periksa":["Periksa","Scan"],"/belajar":["Belajar","Learn"],"/kisah":["Kisah","Stories"],"/jadwal":["Jadwal","Sched."],"/riwayat":["Riwayat","History"],"/akun":["Akun","Account"],"/":["Beranda","Home"],"/harga":["Harga","Pricing"],"/bantuan":["Bantuan","Help"],"/masuk":["Masuk","Log in"]};
    const bnActive=items.some(([hr])=>hr===path)?path:activeHref; bn.innerHTML=items.map(([hr,l])=>`<a href="#${hr}" class="${bnActive===hr?"on":""}" ${bnActive===hr?'aria-current="page"':""}>${bnShort[hr]?bnShort[hr][LANG==="en"?1:0]:l}</a>`).join(""); }
}
function needLogin(){ if(!me){ location.hash="#/masuk"; return true;} return false; }
function closeBtn(href){ return `<button class="closeX" title="${L("Tutup","Close")}" aria-label="${L("Tutup","Close")}" data-nav="${href}">×</button>`; }
function focusHeading(){ const h=app.querySelector("h2,h1"); if(h){ if(!h.hasAttribute("tabindex")) h.setAttribute("tabindex","-1"); h.focus({preventScroll:true}); } }
function errBox(id){ return `<p class="err" id="${id}"></p>`; }
document.addEventListener("click",e=>{ if(e.target.closest&&e.target.closest("[data-retry]")) route(); });
let _printOpened=[];
window.addEventListener("beforeprint",()=>{ _printOpened=[]; document.querySelectorAll("details:not([open])").forEach(d=>{ d.setAttribute("open",""); _printOpened.push(d); }); document.querySelectorAll("#findList .row").forEach(rw=>{ if(rw.style.display==="none"){ rw.dataset.printHidden="1"; rw.style.display=""; } }); });
window.addEventListener("afterprint",()=>{ _printOpened.forEach(d=>d.removeAttribute("open")); _printOpened=[]; document.querySelectorAll("#findList .row[data-print-hidden]").forEach(rw=>{ rw.style.display="none"; delete rw.dataset.printHidden; }); });
document.addEventListener("focusin",e=>{ const tip=e.target.closest&&e.target.closest("[data-tip]"); if(tip){ const el=document.getElementById(tip.dataset.tip); if(el) el.textContent=tip.dataset.tiptext||""; } });
document.addEventListener("keydown",e=>{ if(e.key!=="Enter"&&e.key!==" ") return; const tip=e.target.closest&&e.target.closest("[data-tip]"); if(tip){ e.preventDefault(); const el=document.getElementById(tip.dataset.tip); if(el) el.textContent=tip.dataset.tiptext||""; } });
function setErr(id,msg,fieldId){ const e=$(id); if(e) e.textContent=msg||""; if(!msg){ document.querySelectorAll("[aria-invalid]").forEach(f=>f.removeAttribute("aria-invalid")); return; } if(fieldId){ const f=$(fieldId); if(f){ f.setAttribute("aria-invalid","true"); if(e){ const anchor=f.closest(".pwwrap")||f; anchor.insertAdjacentElement("afterend",e); } f.focus(); if(e) setTimeout(()=>scrollToEl(e),60); } } }
function focusErrField(code,fallback){ const map={"auth.badEmail":"email","auth.emailTaken":"email","auth.weakPw":"pw","auth.breachedPw":"pw","auth.2faBad":"tfaCode","auth.badCreds":"pw","auth.turnstile":"email","auth.resetInvalid":"pw"}; return map[code]||fallback; }

function viewLanding(){
  app.innerHTML=`
  <h1>${L("Ketahui celah keamanan situsmu sebelum penyerang menemukannya.","Know your site's security gaps before attackers find them.")}</h1>
  <p class="sub">${L("Pemeriksaan pasif, skor 0–100, dan laporan siap kirim untuk bug bounty yang sah.","Passive scanning, a 0–100 score, and submission-ready reports for legitimate bug bounties.")}</p>
  <div class="card" style="border:2px solid var(--accent)"><h3 style="margin-top:0">${L("Periksa situsmu sekarang — tanpa daftar","Scan your site now — no signup")}</h3>
    <form id="fAnon" novalidate><label for="anonUrl">${t("alamatSitus")}</label><input type="text" id="anonUrl" inputmode="url" autocomplete="url" aria-required="true" placeholder="${L("contoh: situs.go.id","e.g. example.com")}">
    <label class="check"><input type="checkbox" id="anonAuth"> ${L("Saya menyatakan situs ini milik saya atau masuk ruang lingkup program bug bounty resmi.","I confirm this site is mine or within an official bug bounty program's scope.")}</label>
    <div id="tsBox"></div>
    ${errBox("anonErr")}
    <div id="anonProg"></div>
    <button id="anonGo" type="submit">${t("periksaSekarang")}</button></form>
    <p class="muted">${L("Gratis 5x sehari tanpa akun. Daftar untuk riwayat, laporan unduhan, dan jadwal otomatis.","Free 5 times a day without an account. Sign up for history, downloadable reports, and automatic schedules.")}</p>
  </div>
  <div class="btnrow"><a class="btn" href="#/daftar">${t("mulaiGratis")}</a><a class="btn ghost" href="#/contoh">${t("lihatContoh")}</a></div>
  <div class="statstrip"><div class="st"><b>41</b>${L("Pemeriksaan otomatis","Automated checks")}</div><div class="st"><b>0–100</b>${L("Skor lapisan standar","Standard-layer score")}</div><div class="st"><b>100%</b>${L("Pasif &amp; non-intrusif","Passive &amp; non-intrusive")}</div><div class="st"><b>PDF</b>${L("Laporan siap kirim","Submission-ready reports")}</div></div>
  <div class="hero-visual"><div class="browserbar"><span class="muted" style="font-size:12px;margin-left:6px">${L("contoh hasil pemeriksaan","sample scan result")}</span></div>
  <div style="display:flex;gap:16px;flex-wrap:wrap;align-items:center"><div style="font-size:44px;font-weight:800;color:var(--warn)">73<span style="font-size:18px;color:var(--muted);margin-left:5px">/100 · C</span></div>
  <div style="flex:1;min-width:220px"><div style="margin:4px 0">${ic("check")} ${L("HTTPS aktif","HTTPS active")} · ${ic("lock")} ${L("Sertifikat TLS valid","Valid TLS certificate")}</div><div style="margin:4px 0">${ic("x")} ${L("Pengalihan HTTP ke HTTPS belum ada","HTTP to HTTPS redirect missing")} · ${ic("x")} ${L("HSTS belum ada","HSTS missing")}</div><div style="margin:4px 0">${ic("alert")} ${L("Header CSP masih lemah","CSP header still weak")}</div><div class="muted" style="font-size:13px">${L("Setiap temuan dilengkapi bukti teknis dan cara perbaikannya.","Every finding comes with technical evidence and a fix.")}</div></div></div></div>
  <h2>${t("kenapa")}</h2>
  <div class="whygrid">${[["chart",L("Skor & Nilai Huruf","Score & Letter Grade"),L("A sampai E, mudah dipahami siapa pun","A to E, easy for anyone to understand")],["search",L("Pelacakan Langkah","Step Tracking"),L("Setiap langkah pemeriksaan terlihat jelas","Every scan step is clearly visible")],["file",L("Laporan PDF & Word","PDF & Word Reports"),L("Siap kirim ke program resmi","Ready to submit to official programs")],["shield",L("Bukti Teknis","Technical Evidence"),L("Setiap temuan disertai bukti aslinya","Every finding includes its original evidence")],["award",L("Info Lomba Otomatis","Automatic Program Info"),L("Program Indonesia terbaru, diperbarui harian","Latest Indonesian programs, updated daily")]].map(([n,t2,s2],i)=>`<div class="card${i===0?" wide":""}"><b>${ic(n)} ${t2}</b><div class="muted">${s2}</div></div>`).join("")}</div>
  <h2>${L("Jujur soal lapisan","Honest about layers")}</h2>
  <div class="card" style="border-left:4px solid var(--ok)"><h3 style="margin-top:0">${L("Ini pemeriksaan lapisan standar","This is a standard-layer scan")}</h3><p class="muted">${L("SIAP Aman memeriksa fondasi keamanan situs: HTTPS, sertifikat, header, cookie, berkas sensitif terbuka, perlindungan email, dan paparan lainnya — semua dari luar, tanpa membobol. <b>Kalau lapisan standar saja buruk, lapisan dalam hampir pasti lebih buruk.</b> Skor bagus berarti fondasi rapi, bukan jaminan bebas celah dalam; untuk celah dalam perlu uji penetrasi atau program bug bounty.","SIAP Aman checks the security foundation of a site: HTTPS, certificates, headers, cookies, exposed sensitive files, email protection, and other exposure — all from the outside, without breaking in. <b>If the standard layer alone is poor, deeper layers are almost certainly worse.</b> A good score means a tidy foundation, not a guarantee against deep flaws; deep flaws require penetration testing or a bug bounty program.")}</p></div>
  <h2>${L("Kisah nyata yang memotivasi","Real stories that motivate")}</h2>
  <div class="featgrid">
    <div class="card"><h3 style="margin-top:0">${ic("award")} ${L("Rp2,3 miliar dari bug bounty","Rp2.3 billion from bug bounties")}</h3><p class="muted">${L("Muhammad Zaid Ghifari, lulusan SMP dari Kalimantan, meraih US$25.250 dari satu laporan di Shopify dan total US$137.799 dari perusahaan global.","Muhammad Zaid Ghifari, a junior-high graduate from Kalimantan, earned US$25,250 from one Shopify report and US$137,799 total from global companies.")}</p><p><a href="#/kisah">${L("Baca kisahnya","Read his story")} →</a></p></div>
    <div class="card"><h3 style="margin-top:0">${ic("globe")} ${L("US$1 juta di usia 19","US$1 million at 19")}</h3><p class="muted">${L("Santiago Lopez dari Argentina menjadi miliarder bug bounty pertama di dunia — mulai usia 16, hadiah pertama hanya US$50.","Santiago Lopez from Argentina became the world's first bug bounty millionaire — starting at 16, his first bounty was just US$50.")}</p><p><a href="#/kisah">${L("Baca kisahnya","Read his story")} →</a></p></div>
    <div class="card"><h3 style="margin-top:0">${ic("news")} ${L("Berita cyber tiap hari","Cyber news every day")}</h3><p class="muted">${L("Berita keamanan siber terbaru dari sumber global, diperbarui otomatis setiap hari di halaman Kisah Nyata.","The latest cybersecurity news from global sources, auto-updated daily on the Real Stories page.")}</p><p><a href="#/kisah">${L("Lihat berita","See the news")} →</a></p></div>
  </div>
  <h2>${t("caraKerja")}</h2>
  <div class="card"><b>1. ${L("Masukkan alamat situs","Enter a site address")}</b><div class="muted">${L("Situs milikmu atau yang masuk ruang lingkup program resmi.","Your own site, or one within an official program's scope.")}</div></div>
  <div class="card"><b>2. ${L("Pemeriksaan berjalan","The scan runs")}</b><div class="muted">${L("HTTPS, sertifikat, header, cookie, dan security.txt diperiksa satu per satu.","HTTPS, certificate, headers, cookies, and security.txt are checked one by one.")}</div></div>
  <div class="card"><b>3. ${L("Unduh laporan","Download the report")}</b><div class="muted">${L("PDF, Word, cetak, atau salin untuk dikirim ke program bug bounty.","PDF, Word, print, or copy it to submit to a bug bounty program.")}</div></div>`;
  bindAnonScan();
}
function bindAnonScan(){
  const go=$("anonGo"); if(!go) return;
  initTurnstile();
  $("fAnon").onsubmit=async(ev)=>{
    ev.preventDefault();
    setErr("anonErr","");
    const url=$("anonUrl").value.trim();
    if(!url) return setErr("anonErr",L("Masukkan alamat situs dulu.","Enter a site address first."),"anonUrl");
    if(!$("anonAuth").checked) return setErr("anonErr",L("Centang pernyataan izin dulu.","Tick the authorization statement first."),"anonAuth");
    if(tsBelumSiap("anonErr")) return;
    const doneBusy=busy(go,L("Memeriksa…","Scanning…"));
    try{
      const d=await api("/api/scan/anon/start",{method:"POST",body:{url,authorized:true,turnstileToken:tsToken()}});
      const prog=$("anonProg"); scrollToEl(prog);
      const poll=async()=>{
        try{
          const j=await api("/api/scan/anon/job/"+d.jobId);
          prog.innerHTML=`<div class="progress" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${j.percent}" aria-label="${L("Kemajuan pemeriksaan","Scan progress")}" style="margin-top:12px;height:12px"><div style="width:${j.percent}%"></div></div><p class="muted" role="status">${esc(LANG==="en"?(j.stepLabelEn||j.stepLabel):j.stepLabel)}… ${j.percent}%</p>`;
          if(j.status==="selesai"){ clearInterval(pollTimer); location.hash="#/r/"+j.resultPublicId; }
          else if(j.status==="gagal"){ clearInterval(pollTimer); doneBusy(); prog.innerHTML=""; setErr("anonErr",L("Pemeriksaan gagal. Coba lagi.","Scan failed. Please try again."),"anonUrl"); }
        }catch(e){ clearInterval(pollTimer); doneBusy(); setErr("anonErr",e.message,"anonUrl"); }
      };
      poll(); pollTimer=setInterval(poll,1000);
    }catch(e){ doneBusy(); setErr("anonErr",e.message,"anonUrl"); }
  };
}
function viewContoh(){
  app.innerHTML=`${closeBtn("/")}
  <h2>${L("Contoh Laporan","Sample Report")}</h2>
  <div class="card"><div class="score"><div class="num" style="color:var(--warn)">73<span style="font-size:15px;color:var(--muted)">/100</span></div><div><div class="grade">${L("Nilai C — cukup, masih ada celah","Grade C — fair, gaps remain")}</div><div class="muted">https://contoh.go.id</div></div></div></div>
  <div class="card">
    <div class="sumchips"><span class="sumchip gagal">${t("gagal")} 2</span><span class="sumchip peringatan">${t("peringatan")} 1</span><span class="sumchip lolos">${t("lolos")} 1</span></div>
    <div class="row"><div class="t">${L("Pengalihan HTTP ke HTTPS","HTTP to HTTPS Redirect")}</div><span class="st-gagal">${ic("x")} ${t("gagal")}</span> <span class="muted">· ${t("tingkat")}: <span class="sev-tinggi">${sevL("tinggi")}</span></span><pre class="ev">GET http://contoh.go.id/ → 200 OK (${L("tidak dialihkan","not redirected")})</pre></div>
    <div class="row"><div class="t">Strict-Transport-Security (HSTS)</div><span class="st-gagal">${ic("x")} ${t("gagal")}</span> <span class="muted">· ${t("tingkat")}: <span class="sev-sedang">${sevL("sedang")}</span></span></div>
    <div class="row"><div class="t">Content-Security-Policy (CSP)</div><span class="st-peringatan">${ic("alert")} ${t("peringatan")}</span> <span class="muted">· ${t("tingkat")}: <span class="sev-sedang">${sevL("sedang")}</span></span></div>
    <div class="row"><div class="t">${L("Koneksi HTTPS","HTTPS Connection")}</div><span class="st-lolos">${ic("check")} ${t("lolos")}</span> <span class="muted">· ${L("HTTPS merespons dengan status 200.","HTTPS responded with status 200.")}</span></div>
    <p class="muted">${L("Perhitungan skor: 100 − 15 (pengalihan) − 8 (HSTS) − 4 (CSP) = 73. Ini contoh ringkas — laporan asli memuat 41 pemeriksaan lengkap dengan bukti teknis dan cara perbaikannya.","Score math: 100 − 15 (redirect) − 8 (HSTS) − 4 (CSP) = 73. This is a condensed sample — a real report contains all 41 checks with technical evidence and fixes.")}</p>
  </div>
  <a class="btn" href="#/daftar">${L("Buat Laporan untuk Situsmu","Create a Report for Your Site")}</a>`;
}
function viewHarga(){
  app.innerHTML=`<h2>${t("hargaJudul")}</h2>
  <div class="pricegrid">
  <div class="card"><b>${L("GRATIS","FREE")}</b><div class="price">Rp0</div><p class="muted">${ic("check")} ${L("10 pemeriksaan / bulan","10 scans / month")}<br>${ic("check")} ${L("Skor & temuan lengkap","Full score & findings")}<br>${ic("check")} ${L("Laporan TXT & salin","TXT report & copy")}</p><a class="btn ghost" href="#/daftar">${t("mulaiGratis")}</a></div>
  <div class="card pro"><b>PRO</b><div class="price">${L("Rp49rb","Rp49k")}<span style="font-size:16px">${L("/bulan","/month")}</span></div><p class="muted">${ic("check")} ${L("Pemeriksaan tanpa batas","Unlimited scans")}<br>${ic("check")} ${L("Laporan PDF & Word","PDF & Word reports")}<br>${ic("check")} ${L("Tren skor & riwayat penuh","Score trends & full history")}<br>${ic("check")} ${L("Pemeriksaan terjadwal","Scheduled scans")}</p><a class="btn" href="#/daftar?plan=pro">${L("Pilih Pro","Choose Pro")}</a></div>
  </div>
  <p class="muted">${L("Pembayaran Pro dibuka setelah masa awal; akun Gratis tetap gratis selamanya.","Pro payments open after the launch period; Free accounts stay free forever.")}</p>`;
}
function viewBantuan(){
  app.innerHTML=`<h2>${t("bantuanJudul")}</h2>
  <div class="card"><h3 style="margin-top:0">${L("Cara memeriksa situs","How to scan a site")}</h3><p class="muted">${L("Masuk, buka menu Pemeriksa, masukkan alamat situs milikmu atau yang masuk ruang lingkup program bug bounty resmi, centang pernyataan izin, lalu klik Periksa Sekarang. Lingkaran kemajuan menunjukkan prosesnya langkah demi langkah.","Log in, open the Scanner menu, enter the address of your own site or one within an official bug bounty program's scope, tick the authorization statement, then click Scan Now. The progress ring shows the process step by step.")}</p></div>
  <div class="card"><h3 style="margin-top:0">${L("Arti skor","Score meaning")}</h3><p class="muted">${L("90–100 (A) sangat aman · 80–89 (B) baik · 70–79 (C) cukup · di bawah 70 perlu perbaikan segera. Setiap temuan menunjukkan dampak dan cara memperbaikinya.","90–100 (A) very safe · 80–89 (B) good · 70–79 (C) fair · below 70 needs immediate fixes. Every finding shows its impact and how to fix it.")}</p></div>
  <div class="card"><h3 style="margin-top:0">${L("Mengunduh laporan","Downloading reports")}</h3><p class="muted">${L("Di halaman hasil gunakan Unduh PDF, Word, atau TXT. PDF cocok dilampirkan ke laporan bug bounty; Word cocok bila laporan perlu disunting dulu.","On the results page use Download PDF, Word, or TXT. PDF suits bug bounty attachments; Word suits reports that need editing first.")}</p></div>
  <div class="card"><h3 style="margin-top:0">${L("Keamanan akun","Account security")}</h3><p class="muted">${L("Aktifkan verifikasi dua langkah (2FA) di menu Akun Saya. Jangan bagikan kata sandi atau kode 2FA kepada siapa pun, termasuk yang mengaku dari SIAP Aman.","Enable two-factor verification (2FA) in the My Account menu. Never share your password or 2FA codes with anyone, including people claiming to be from SIAP Aman.")}</p></div>
  <div class="card"><h3 style="margin-top:0">${L("Melaporkan celah situs pemerintah","Reporting government site flaws")}</h3><p class="muted">${L("Bila situs tidak punya program bug bounty, kirim laporan ke kontak di berkas security.txt situs itu (alamat situs + /.well-known/security.txt) atau ke BSSN di <a class='actlink' href='mailto:bantuan70@bssn.go.id'>bantuan70@bssn.go.id</a>. Sertakan alamat halaman, jenis celah, langkah reproduksi, dan dampaknya.","If a site has no bug bounty program, send your report to the contact in its security.txt file (site address + /.well-known/security.txt) or to BSSN at <a class='actlink' href='mailto:bantuan70@bssn.go.id'>bantuan70@bssn.go.id</a>. Include the page address, flaw type, reproduction steps, and impact.")}</p></div>
  <div class="card"><h3 style="margin-top:0">${L("Kontak","Contact")}</h3><p class="muted">${L("Pertanyaan dan laporan gangguan melalui email dukungan pada halaman Kontak. Kami menanggapi pada hari kerja.","Questions and incident reports go through the support email on the Contact page. We respond on business days.")}</p></div>`;
}
async function viewJadwal(){
  if(needLogin())return;
  app.innerHTML=`<h2>${t("jadwalJudul")}</h2><div id="sch"><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:120px"></div></div>
  <div class="card"><h3 style="margin-top:0">${t("tambahJadwal")}</h3><form id="fJadwal" novalidate><label for="schUrl">${t("alamatSitus")}</label><input type="text" id="schUrl" inputmode="url" autocomplete="url" aria-required="true" placeholder="situs.go.id"><label id="freqLbl">${LANG==="en"?"Frequency":"Frekuensi"}</label><div class="themeopts" role="group" aria-labelledby="freqLbl"><button type="button" class="ghost" data-freq="harian" aria-pressed="false">${LANG==="en"?"Daily":"Harian"}</button><button type="button" class="ghost on" data-freq="mingguan" aria-pressed="true">${LANG==="en"?"Weekly":"Mingguan"}</button><button type="button" class="ghost" data-freq="bulanan" aria-pressed="false">${LANG==="en"?"Monthly":"Bulanan"}</button></div>${errBox("schErr")}<button id="schSave" type="submit" style="margin-top:10px">${t("simpanJadwal")}</button></form><p class="muted">${LANG==="en"?"You will be notified by email and dashboard if the score drops or new findings appear. Free plan: 1 schedule.":"Kamu diberi tahu lewat email dan dasbor bila skor turun atau ada temuan baru. Paket Gratis: 1 jadwal."}</p></div>`;
  let freq="mingguan";
  document.querySelectorAll("[data-freq]").forEach(b=>b.onclick=()=>{ freq=b.dataset.freq; document.querySelectorAll("[data-freq]").forEach(x=>{ x.classList.toggle("on",x===b); x.setAttribute("aria-pressed",x===b?"true":"false"); }); });
  const load=async()=>{
    try{ const d=await api("/api/schedules");
      $("sch").innerHTML=d.schedules.length?d.schedules.map(s=>`<div class="card"><div class="t">${esc(s.target)}</div><p class="muted">${esc(LANG==="en"?({harian:"Daily",mingguan:"Weekly",bulanan:"Monthly"}[s.freq]||s.freq):({harian:"Harian",mingguan:"Mingguan",bulanan:"Bulanan"}[s.freq]||s.freq))} · ${s.active?(LANG==="en"?"active":"aktif"):(LANG==="en"?"paused":"jeda")} · ${LANG==="en"?"next":"berikutnya"}: ${dts(s.nextRun)}${s.lastScore!==null&&s.lastScore!==undefined?" · "+(LANG==="en"?"last score":"skor terakhir")+": "+s.lastScore:""}</p><div class="btnrow"><button class="ghost" data-toggle="${s.id}" data-on="${s.active?0:1}">${s.active?(LANG==="en"?"Pause":"Jeda"):(LANG==="en"?"Resume":"Lanjutkan")}</button><button class="ghost" data-del="${s.id}" style="color:var(--bad);border-color:var(--bad)">${LANG==="en"?"Delete":"Hapus"}</button></div></div>`).join(""):`<div class="card"><p class="muted">${LANG==="en"?"No schedules yet. Add one below.":"Belum ada jadwal. Tambahkan di bawah."}</p></div>`;
      document.querySelectorAll("[data-toggle]").forEach(b=>b.onclick=async()=>{ const d=busy(b); try{ await api("/api/schedules/"+b.dataset.toggle,{method:"POST",body:{active:b.dataset.on==="1"}}); toast(b.dataset.on==="1"?L("Jadwal dilanjutkan.","Schedule resumed."):L("Jadwal dijeda.","Schedule paused.")); load(); }catch(e){ d(); toast(e.message,true); } });
      document.querySelectorAll("[data-del]").forEach(b=>b.onclick=async()=>{ if(await confirmDialog(LANG==="en"?"Delete this schedule?":"Hapus jadwal ini?")){ const d=busy(b); try{ await api("/api/schedules/"+b.dataset.del,{method:"DELETE"}); toast(L("Jadwal dihapus.","Schedule deleted.")); load(); }catch(e){ d(); toast(e.message,true); } } });
    }catch(e){ $("sch").innerHTML=errHtml(e); }
  };
  load();
  $("fJadwal").onsubmit=async(ev)=>{ ev.preventDefault(); setErr("schErr",""); const _sb=$("schSave"); const doneBusy=busy(_sb,L("Menyimpan…","Saving…")); try{ const created=await api("/api/schedules",{method:"POST",body:{target:$("schUrl").value,freq}}); $("schUrl").value=""; toast(L("Jadwal tersimpan.","Schedule saved.")); await load(); const card=[...document.querySelectorAll("#sch .card")].find(c=>c.textContent.includes(created.target||"")); if(card){ card.classList.add("flash"); scrollToEl(card); setTimeout(()=>card.classList.remove("flash"),2600); } }catch(e){ setErr("schErr",e.message,"schUrl"); } doneBusy(); };
}
async function viewTim(){
  if(needLogin())return;
  app.innerHTML=`<h2>${t("tim")}</h2><div id="teamBox"><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:140px"></div></div>`;
  const load=async()=>{
    try{
      const d=await api("/api/team");
      const inv=await api("/api/team/invites").catch(()=>({invites:[]}));
      const invHtml=(inv.invites||[]).map(iv=>`<div class="card" style="border-left:4px solid var(--warn)"><h3 style="margin-top:0">${L("Undangan tim","Team invitation")}</h3><p class="muted">${L("Kamu diundang ke tim","You are invited to team")} <b>${esc(iv.name)}</b> ${L("sebagai","as")} ${esc(LANG==="en"?({pemilik:"owner",admin:"admin",anggota:"member"}[iv.role]||iv.role):iv.role)}.</p><div class="btnrow"><button data-inv-acc="${iv.teamId}">${L("Terima","Accept")}</button><button class="ghost" data-inv-dec="${iv.teamId}">${L("Tolak","Decline")}</button></div></div>`).join("");
      const bindInv=()=>{ document.querySelectorAll("[data-inv-acc]").forEach(b=>b.onclick=async()=>{ const d=busy(b,L("Memproses…","Processing…")); try{ await api("/api/team/respond",{method:"POST",body:{teamId:b.dataset.invAcc,accept:true}}); toast(L("Kamu bergabung ke tim.","You joined the team.")); load(); }catch(e){ d(); if(e.code==="auth.needVerify"||/konfirmasi|confirm/i.test(e.message)){ toast(e.message,true); const card=b.closest(".card"); if(card&&!card.querySelector("[data-resend-v]")){ const rb=document.createElement("button"); rb.className="ghost"; rb.dataset.resendV="1"; rb.textContent=L("Kirim tautan konfirmasi email","Send email confirmation link"); rb.onclick=async()=>{ const dd=busy(rb); try{ await api("/api/auth/resend-verify",{method:"POST"}); toast(L("Tautan konfirmasi dikirim. Periksa emailmu.","Confirmation link sent. Check your email.")); }catch(e2){ toast(e2.message,true); } dd(); }; card.appendChild(rb); scrollToEl(rb); } } else toast(e.message,true); } }); document.querySelectorAll("[data-inv-dec]").forEach(b=>b.onclick=async()=>{ const d=busy(b); try{ await api("/api/team/respond",{method:"POST",body:{teamId:b.dataset.invDec,accept:false}}); toast(L("Undangan ditolak.","Invitation declined.")); load(); }catch(e){ d(); toast(e.message,true); } }); };
      if(!d.team){ $("teamBox").innerHTML=invHtml+`<div class="card"><p class="muted">${LANG==="en"?"You are not in a team yet. Create one to share scans with colleagues.":"Kamu belum tergabung dalam tim. Buat tim untuk berbagi pemeriksaan dengan rekan."}</p><label>${LANG==="en"?"Team name":"Nama tim"}</label><input type="text" id="teamName" placeholder="${L("mis. Tim Keamanan","e.g. Security Team")}">${errBox("tErr")}<button id="btnTeam">${t("buatTim")}</button></div>`;
        bindInv();
        $("btnTeam").onclick=async()=>{ const d=busy($("btnTeam"),L("Membuat…","Creating…")); try{ await api("/api/team",{method:"POST",body:{name:$("teamName").value}}); toast(L("Tim dibuat.","Team created.")); load(); }catch(e){ d(); setErr("tErr",e.message,"teamName"); } };
        return;
      }
      const team=d.team; const myRole=(team.members.find(m=>m.userId===me.id)||{}).role;
      const scans=await api("/api/team/scans").catch(()=>({scans:[]}));
      $("teamBox").innerHTML=invHtml+`<div class="card"><h3 style="margin-top:0">${esc(team.name)}</h3>
      ${team.members.map(m=>`<div class="row"><div class="t">${esc(m.name)}${m.pending?" ("+(LANG==="en"?"invited":"diundang")+")":m.status==="diundang"?" ("+(LANG==="en"?"awaiting acceptance":"menunggu persetujuan")+")":""}</div><span class="muted">${esc(m.email)} · ${esc(LANG==="en"?({pemilik:"owner",admin:"admin",anggota:"member"}[m.role]||m.role):m.role)}</span>${myRole!=="anggota"&&m.role!=="pemilik"?` <button class="ghost" data-rm="${esc(m.email)}" style="width:auto;padding:6px 12px;color:var(--bad);border-color:var(--bad)">${LANG==="en"?"Remove":"Keluarkan"}</button>`:""}</div>`).join("")}
      ${myRole!=="anggota"?`<label>${LANG==="en"?"Invite by email":"Undang lewat email"}</label><input type="email" id="invEmail" autocomplete="email" placeholder="rekan@email.com"><div class="themeopts" role="group" aria-label="${LANG==="en"?"Role":"Peran"}"><button type="button" class="ghost on" data-role="anggota" aria-pressed="true">${LANG==="en"?"Member":"Anggota"}</button><button type="button" class="ghost" data-role="admin" aria-pressed="false">Admin</button></div>${errBox("tErr")}<button id="btnInv" style="margin-top:10px">${t("undang")}</button>`:""}
      ${myRole!=="pemilik"?`<button class="ghost" id="btnLeave" style="margin-top:10px;color:var(--bad);border-color:var(--bad)">${LANG==="en"?"Leave team":"Keluar dari tim"}</button>`:""}
      </div>
      <div class="card recent"><h3 style="margin-top:0">${t("periksaTim")}</h3>${scans.scans.length?scans.scans.map(s=>`<a href="#/hasil?id=${s.id}"><span><b>${esc(s.host)}</b><br><span class="muted">${esc(s.by)} · ${dts(s.scannedAt)}</span></span><span class="rs">${s.score} · ${esc(s.grade)}</span></a>`).join(""):`<p class="muted">${LANG==="en"?"No team scans yet.":"Belum ada pemeriksaan tim."}</p>`}</div>`;
      bindInv();
      let role="anggota";
      document.querySelectorAll("[data-role]").forEach(b=>b.onclick=()=>{ role=b.dataset.role; document.querySelectorAll("[data-role]").forEach(x=>{ x.classList.toggle("on",x===b); x.setAttribute("aria-pressed",x===b?"true":"false"); }); });
      const bi=$("btnInv"); if(bi) bi.onclick=async()=>{ const em=$("invEmail").value.trim(); const d=busy(bi,L("Mengirim…","Sending…")); try{ await api("/api/team/invite",{method:"POST",body:{email:em,role}}); toast(L("Undangan terkirim ke ","Invitation sent to ")+em); load(); }catch(e){ d(); setErr("tErr",e.message,"invEmail"); } };
      document.querySelectorAll("[data-rm]").forEach(b=>b.onclick=async()=>{ if(await confirmDialog(LANG==="en"?"Remove this member?":"Keluarkan anggota ini?")){ const d=busy(b); try{ await api("/api/team/remove",{method:"POST",body:{email:b.dataset.rm}}); toast(L("Anggota dikeluarkan.","Member removed.")); load(); }catch(e){ d(); toast(e.message,true); } } });
      const bl=$("btnLeave"); if(bl) bl.onclick=async()=>{ if(await confirmDialog(LANG==="en"?"Leave this team?":"Keluar dari tim ini?")){ const d=busy(bl); try{ await api("/api/team/remove",{method:"POST",body:{email:me.email}}); toast(L("Kamu keluar dari tim.","You left the team.")); load(); }catch(e){ d(); toast(e.message,true); } } };
    }catch(e){ $("teamBox").innerHTML=errHtml(e); }
  };
  load();
}
async function viewStatus(){
  app.innerHTML=`<h2>${t("status")}</h2><div id="stBox"><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:140px"></div></div>`;
  try{
    const d=await api("/api/status");
    const stNote=(c)=>c==="belum-ada-pemeriksaan"?L("Belum ada pemeriksaan","No scans yet"):c==="mode-catatan"?L("Mode catatan — email belum aktif","Log mode — email not active yet"):errT(c);
    const row=(label,ok,note)=>`<div class="row"><div class="t">${label}</div><span class="${ok?"st-lolos":"st-peringatan"}">${ok?ic("check")+" "+(LANG==="en"?"Operational":"Beroperasi normal"):ic("alert")+" "+esc(note||"")}</span></div>`;
    $("stBox").innerHTML=`<div class="card">${row(LANG==="en"?"Application":"Aplikasi",d.app==="ok")}${row(LANG==="en"?"Scanning":"Pemeriksaan",d.scan==="ok",stNote(d.scan))}${row("Email",d.email==="ok",stNote(d.email))}<p class="muted">${LANG==="en"?"Last checked":"Terakhir diperiksa"}: ${dts(d.checkedAt)} · ${LANG==="en"?"Version":"Versi"} ${esc(d.version)}${d.lastScanOkAt?" · "+(LANG==="en"?"Last successful scan":"Pemeriksaan sukses terakhir")+": "+dts(d.lastScanOkAt):""}</p></div>`;
  }catch(e){ $("stBox").innerHTML=errHtml(e); }
}
function viewTentang(){
  app.innerHTML=`${closeBtn(me?"/akun":"/")}<h2>${L("Tentang SIAP Aman","About SIAP Aman")}</h2>
  <div class="card" style="text-align:center"><img id="aboutLogo" src="${document.documentElement.dataset.theme==="dark"?"/logo-wordmark-putih.webp":"/logo-wordmark.webp"}" alt="SIAP Aman" style="max-width:220px;width:70%"><p class="muted" style="margin-top:10px">${L("Pemeriksa Keamanan Web","Web Security Scanner")}<br>${L("Versi","Version")} <span id="appVer2">…</span> · 2026</p></div>
  <div class="card"><h3 style="margin-top:0">${L("Dikembangkan oleh","Developed by")}</h3><p class="muted"><b>SIAP — Sistem Informasi Akbar Platform</b><br>Anugerah Akbar<br>${L("Indonesia","Indonesia")}</p></div>
  <div class="card"><h3 style="margin-top:0">${L("Tentang aplikasi","About the app")}</h3><p class="muted">${L("SIAP Aman memeriksa keamanan situs web secara pasif dan non-intrusif: HTTPS dan pengalihan, sertifikat dan versi TLS, header keamanan, bendera cookie, bocoran versi teknologi, dan berkas security.txt. Hasilnya berupa skor 0–100, temuan per tingkat risiko beserta dampak dan cara perbaikannya, pemetaan OWASP Top 10, perbandingan perubahan antar-pemeriksaan, pemeriksaan terjadwal, dan laporan siap kirim untuk program bug bounty resmi.","SIAP Aman scans website security passively and non-intrusively: HTTPS and redirects, certificates and TLS versions, security headers, cookie flags, technology version leaks, and the security.txt file. Results include a 0–100 score, findings by severity with impact and fixes, OWASP Top 10 mapping, change comparison between scans, scheduled scans, and submission-ready reports for official bug bounty programs.")}</p></div>
  <div class="card"><h3 style="margin-top:0">${L("Riwayat versi","Version history")}</h3><p class="muted"><b>1.17.13</b> — ${L("Audit Putaran 4: undangan tim hanya bisa diterima sesudah email terkonfirmasi, masuk Google kini melewati gerbang 2FA, ganti/nonaktifkan 2FA wajib kata sandi dengan batas percobaan, kode pemulihan 80 bit, token lama dibatalkan saat token baru terbit, penjaga SSRF mengenali bentuk IPv6 terpetakan, pemilik platform gagal-tertutup tanpa OWNER_EMAIL, kuota anonim global, service worker terdaftar sejak kunjungan pertama, modal di atas navigasi, cetak/PDF memuat bukti lengkap dan terbaca dari tema gelap, formulir mendukung Enter, fokus rute sesudah render, dan banyak poles aksesibilitas.","Audit Round 4: team invites can only be accepted after email confirmation, Google sign-in now passes the 2FA gate, changing/disabling 2FA requires the password with attempt limits, 80-bit recovery codes, old tokens are invalidated when new ones are issued, the SSRF guard recognizes mapped IPv6 forms, platform owner fails closed without OWNER_EMAIL, a global anonymous quota, the service worker registers from the first visit, modals sit above navigation, print/PDF includes full evidence readable from dark theme, forms support Enter, route focus after render, plus many accessibility polish items.")}<br><b>1.17.11</b> — ${L("Audit Putaran 3: nilai cookie situs tidak lagi tampil di bukti hasil, webhook diperbaiki, batas API ditegakkan saat pindai berjalan, rahasia 2FA terenkripsi, undangan tim menunggu persetujuan, label menu HP diperpendek, target sentuh grafik diperbesar, dan banyak poles aksesibilitas.","Audit Round 3: site cookie values no longer appear in result evidence, webhooks fixed, API limits enforced while scans run, 2FA secrets encrypted, team invites await acceptance, phone menu labels shortened, chart touch targets enlarged, plus many accessibility polish items.")}<br><b>1.17.9</b> — ${L("Kotak garis hijau pada judul halaman sesudah pindah halaman dihilangkan (fokus programatis tidak lagi menggambar garis), sesudah bukti tangkapan layar HP pengguna.","The green outline box on page headings after navigation is removed (programmatic focus no longer draws an outline), following the user phone screenshot proof.")}<br><b>1.17.8</b> — ${L("Tombol pasang aplikasi di footer dihapus atas permintaan pengguna; pemasangan kini murni lewat penawaran Chrome di menu/bilah peramban.","The in-app install button in the footer was removed at the user request; installation is now purely through Chrome own offer in the browser menu/bar.")}<br><b>1.17.7</b> — ${L("Skor pemeriksaan terbaru di Dasbor tidak lagi terpotong dua baris dan ruang kosong kartu riwayat dirapikan, sesudah bukti tangkapan layar HP pengguna.","Recent-scan scores on the Dashboard no longer wrap to two lines and the history card spacing is tightened, following the user phone screenshot proof.")}<br><b>1.17.6</b> — ${L("Menu aktif di navigasi bawah HP kini tegas (tebal + garis hijau) sesudah bukti tangkapan layar perangkat pengguna.","The active item in the phone bottom navigation is now clear (bold + green line) following the user device screenshot proof.")}<br><b>1.17.5</b> — ${L("Tanggal sertifikat konsisten UTC di semua tampilan (tidak lagi beda sehari antar-baris) dan widget verifikasi mengikuti bahasa aplikasi.","Certificate dates are consistently UTC across all views (no more one-day mismatch between lines) and the verification widget follows the app language.")}<br><b>1.17.4</b> — ${L("Tanggal sertifikat kini lokal di semua tampilan hasil (ringkasan, temuan, dan detail TLS), termasuk hasil pindai lama.","Certificate dates are now localized across all result views (summary, findings, and TLS details), including older scans.")}<br><b>1.17.3</b> — ${L("Sapuan final: spasi tingkat temuan jelas, tanggal sertifikat hasil lama ikut lokal, navigasi dari tautan publik berfungsi, logo Tentang terbaca di tema gelap, hadiah & tanggal Program tampil rapi, akhiran /100 dan /bulan bernafas, dan ruang widget verifikasi dicadangkan agar tombol tidak melompat.","Final sweep: clear finding-severity spacing, legacy certificate dates localized, navigation from public links works, the About logo reads in dark theme, tidy Program rewards and dates, breathing room for /100 and /month suffixes, and reserved verification-widget space so buttons do not jump.")}<br><b>1.17.2</b> — ${L("Widget verifikasi manusia kini berganti tema seketika saat tema diganti, dan label status layanan tampil ramah (Belum ada pemeriksaan).","The human-verification widget now switches theme instantly when the theme changes, and service-status labels read friendly (No scans yet).")}<br><b>1.17.1</b> — ${L("Perbaikan putaran mata ketiga: teks pil navigasi aktif kini putih terbaca di dua tema, widget verifikasi manusia tampil lagi saat kembali ke Beranda dan mengikuti pergantian tema, dan halaman selalu mulai dari atas saat berpindah menu.","Third eye-round fixes: active navigation pill text is now readable white in both themes, the human-verification widget reappears when returning Home and follows theme switches, and pages always start at the top when switching menus.")}<br><b>1.17.0</b> — ${L("Putaran cek ulang kedua: tombol saringan terbaca di tema terang, saringan Info ditambahkan, garis OWASP menempel kelompok judul, tanggal sertifikat tampil lokal, badge skor rapat, tautan kartu & tombol harga sejajar, label kekuatan kata sandi, footer menempel bawah, pil navigasi aktif jelas, widget verifikasi mengikuti tema, dan panduan pasang untuk iPhone.","Second re-check round: filter buttons readable in light theme, an Info filter added, OWASP lines grouped with titles, localized certificate dates, a tighter score badge, aligned card links and pricing buttons, a password-strength label, a bottom-anchored footer, a clear active nav pill, theme-following verification widget, and iPhone install guidance.")}<br><b>1.16.1</b> — ${L("Perbaikan PWA: nama berkas logo putih pada daftar simpan service worker dibetulkan dan penyimpanan cangkang kini per-berkas, sehingga pemasangan aplikasi tidak lagi gagal karena satu berkas.","PWA fix: the white-logo filename in the service worker precache list is corrected and shell caching is now per-file, so app installation no longer fails over a single file.")}<br><b>1.16.0</b> — ${L("Audit universal Tahap D (PWA): SIAP Aman bisa dipasang sebagai aplikasi di HP (tombol Pasang aplikasi muncul bila peramban mendukung), cangkang aplikasi tersimpan untuk muat ulang cepat dan tetap terbuka saat koneksi putus sesaat, ikon layar utama iPhone, dan pemberitahuan versi baru.","Universal audit Stage D (PWA): SIAP Aman can be installed as a phone app (an Install button appears when the browser supports it), the app shell is cached for fast reloads and stays open through brief connection drops, an iPhone home-screen icon, and new-version notices.")}<br><b>1.15.0</b> — ${L("Audit universal Tahap C (ritme visual): Beranda kartu utama + kisi 2×2, hasil pindai ber-ringkasan & saringan dengan temuan gagal tampil dulu, Belajar satu lencana + bilah kemajuan per tahap, nominal Kisah sejajar kanan-atas dan berita ber-sumber, skor Contoh konsisten 73/100, kerangka muat berbentuk isi, ritme jarak seragam.","Universal audit Stage C (visual rhythm): homepage lead card + 2×2 grid, scan results with summary & filters and failures first, Learn with a single badge + per-stage progress bars, aligned story amounts and sourced news, consistent 73/100 sample score, content-shaped loading skeletons, uniform spacing rhythm.")}<br><b>1.14.0</b> — ${L("Audit universal Tahap B: tampilan HP 320px rapi (widget anti-bot ringkas, label menu dua baris), target sentuh 44px, sakelar tautan publik berfungsi di halaman hasil, kontras tombol AA, halaman Status/Bantuan terjangkau, pesan galat jaringan dwibahasa + tombol coba lagi, dialog berstandar aksesibilitas (perangkap fokus, Esc), bukti teknis berbahasa Inggris lengkap.","Universal audit Stage B: tidy 320px phone layout (compact anti-bot widget, two-line menu labels), 44px touch targets, working public-link toggle on the result page, AA button contrast, reachable Status/Help pages, bilingual network error messages with retry, accessible dialogs (focus trap, Esc), complete English technical evidence.")}<br><b>1.13.0</b> — ${L("Audit universal putaran 2 Tahap A: hapus akun wajib kata sandi, dialog hapus tampil, anti-rotasi IP untuk kunci masuk, webhook terpin anti-rebinding, API berheader batas laju dan anti-monopoli, jawaban hapus yang jujur, jadwal bisa diubah.","Universal audit round 2 Stage A: account deletion requires password, delete dialog visible, IP-rotation-proof login lockout, pinned webhook anti-rebinding, API rate-limit headers and anti-monopoly, honest delete responses, editable schedules.")}<br><b>1.12.6</b> — ${L("Verifikasi anti-bot Turnstile aktif (kunci terpasang).","Turnstile anti-bot verification active (keys installed).")}<br><b>1.12.5</b> — ${L("Pindai tanpa daftar kini dilindungi verifikasi anti-bot Turnstile (aktif sesudah kunci dipasang).","No-signup scanning is now protected by Turnstile anti-bot verification (active once keys are installed).")}<br><b>1.12.4</b> — ${L("Blacklist URLhaus kini membedakan URL malware aktif dan catatan lama yang sudah tidak aktif.","URLhaus blacklist now distinguishes active malware URLs from inactive historical records.")}<br><b>1.12.3</b> — ${L("Blacklist URLhaus aktif (kunci abuse.ch terpasang).","URLhaus blacklist active (abuse.ch key installed).")}<br><b>1.12.2</b> — ${L("Perbaikan logo pada halaman tautan publik dan polesan tampilan hasil.","Logo fix on public link pages and result display polish.")}<br><b>1.12.1</b> — ${L("Perbaikan: tombol pindai tanpa daftar di Beranda kini berfungsi penuh.","Fix: the no-signup scan button on the homepage now works fully.")}<br><b>1.12.0</b> — ${L("Tahap 3 fitur pesaing: pindai tanpa daftar, tautan hasil publik, badge skor hidup, pemeriksaan DKIM/MTA-STS/TLS-RPT, pustaka JavaScript rentan, blacklist malware & phishing, dan webhook notifikasi Pro. Pemeriksaan kini 41.","Stage 3 competitor features: no-signup scanning, public result links, a live score badge, DKIM/MTA-STS/TLS-RPT checks, vulnerable JavaScript library detection, malware & phishing blacklists, and Pro notification webhooks. Now 41 checks.")}<br><b>1.11.1</b> — ${L("Perbaikan kecil: teks tombol utama Beranda kembali terlihat jelas dan warna teks petunjuk kolom formulir mengikuti tema.","Small fix: the homepage main button text is clearly visible again and form placeholder text follows the theme.")}<br><b>1.11.0</b> — ${L("Polesan visual & aksesibilitas: tombol bahasa untuk pengunjung publik, chip berwarna di Belajar, kontras warna memenuhi standar AA di kedua tema, target sentuh minimal 44px, label formulir terhubung resmi, grafik berlabel pembaca layar, jendela Keluar mendukung Esc, kode 2FA lewat formulir di halaman, harga dua kolom di layar lebar, dan ikon kisah resmi menggantikan emoji.","Visual & accessibility polish: a language toggle for public visitors, colored chips in Learn, AA-standard color contrast in both themes, minimum 44px touch targets, properly linked form labels, screen-reader labeled charts, Esc support on the logout dialog, in-page 2FA code entry, two-column pricing on wide screens, and official story icons replacing emoji.")}<br><b>1.10.0</b> — ${L("Kebenaran tampilan: contoh laporan disatukan (73/C dengan perhitungan terbuka), tanggal tanpa detik, tombol Pro menuju pendaftaran berpenanda, halaman Kontak menampilkan email pemilik, tautan luar disaring skemanya, perubahan tingkat temuan tampil di hasil & laporan, dan ikon aplikasi 512px + maskable untuk pemasangan di HP.","Display accuracy: the sample report is unified (73/C with open score math), dates without seconds, the Pro button leads to a marked signup, the Contact page shows the owner email, external links are scheme-filtered, severity changes appear in results & reports, and 512px + maskable app icons for phone installation.")}<br><b>1.9.0</b> — ${L("Penguatan keamanan & kebenaran pemeriksaan: pemindai menolak alamat jaringan internal (anti-SSRF), sertifikat TLS divalidasi sungguhan (rantai, nama, kedaluwarsa), tuduhan berkas sensitif/panel admin kini diverifikasi isi, penilaian header/SPF/DNSSEC berdasarkan kualitas nilai, batas laju & wajib konfirmasi email untuk memindai, database atomik dengan pemulihan cadangan, kode pemulihan 2FA, dan security.txt/robots/sitemap resmi.","Security & accuracy hardening: the scanner rejects internal-network addresses (anti-SSRF), TLS certificates are truly validated (chain, name, expiry), sensitive-file/admin accusations are now content-verified, header/SPF/DNSSEC grading uses value quality, rate limits & verified-email requirement for scanning, atomic database with backup recovery, 2FA recovery codes, and official security.txt/robots/sitemap.")}<br><b>1.8.1</b> — ${L("Pemeriksaan SPF/DMARC/CAA/DNSSEC kini menilai domain terdaftar yang benar (termasuk subdomain layanan bersama seperti eu.org) dan CAA ditelusuri menaiki hierarki domain sesuai standar.","SPF/DMARC/CAA/DNSSEC checks now evaluate the correct registrable domain (including shared-service subdomains like eu.org) and CAA is looked up by climbing the domain hierarchy per the standard.")}<br><b>1.8.0</b> — ${L("Keamanan aplikasi sendiri diperkuat: CSP ketat tanpa unsafe-inline (skrip dipisah ke berkas eksternal), header isolasi COOP/CORP, dan izin koneksi hanya ke layanan yang dipakai.","Own-app security hardened: strict CSP without unsafe-inline (scripts moved to external files), COOP/CORP isolation headers, and connections allowed only to services actually used.")}<br><b>1.7.1</b> — ${L("Menu Kisah Nyata kini tampil di navigasi bawah HP.","The Real Stories menu now appears in the phone bottom navigation.")}<br><b>1.7.0</b> — ${L("Halaman Kisah Nyata: kisah terverifikasi pemburu bug bounty (termasuk Indonesia), insiden nyata Tokopedia & PDNS, dan berita cyber otomatis harian dari The Hacker News, BleepingComputer, dan Krebs on Security.","Real Stories page: verified bug bounty hunter stories (including Indonesia), real Tokopedia & PDNS incidents, and daily auto-updated cyber news from The Hacker News, BleepingComputer, and Krebs on Security.")}<br><b>1.6.1</b> — ${L("Tautan belajar otomatis beralih ke cadangan/arsip bila mati; tautan program dasar ikut diperiksa harian.","Learning links automatically switch to backup/archive when dead; base program links are also checked daily.")}<br><b>1.6.0</b> — ${L("12 pemeriksaan lapisan standar baru (kualitas CSP, SameSite, SRI, noopener, formulir login, isolasi COOP/CORP, CAA/DNSSEC, subdomain takeover, robots.txt, error bocor, panel admin/API, kunci sertifikat), halaman Belajar dari awam sampai profesional dengan kemajuan tersimpan, lomba CTF dunia otomatis dari CTFtime, dan pemeriksaan tautan belajar harian.","12 new standard-layer checks (CSP quality, SameSite, SRI, noopener, login forms, COOP/CORP isolation, CAA/DNSSEC, subdomain takeover, robots.txt, error leaks, admin/API panels, certificate keys), a Learn page from beginner to professional with saved progress, world CTF competitions auto-updated from CTFtime, and daily learning-link checks.")}<br><b>1.5.0</b> — ${L("Penguatan lapisan standar: berkas sensitif, daftar direktori, subdomain, CMS, SPF/DMARC, konten campuran, CORS, metode HTTP, pengalihan terbuka, dan pesan jujur soal lapisan.","Standard-layer reinforcement: sensitive files, directory listings, subdomains, CMS, SPF/DMARC, mixed content, CORS, HTTP methods, open redirects, and honest layer messaging.")}<br><b>1.4.0</b> — ${L("Bahasa Inggris lengkap, halaman Tentang, dan identitas versi.","Complete English language, About page, and version identity.")}<br><b>1.3.0</b> — ${L("Akun profesional: konfirmasi email, sesi perangkat, perlindungan kata sandi bocor, anti-bot.","Professional accounts: email confirmation, device sessions, breached-password protection, anti-bot.")}<br><b>1.2.0</b> — ${L("Analisis TLS mendalam, jadwal, tim, kunci API, dua bahasa, status layanan.","Deep TLS analysis, schedules, teams, API keys, two languages, service status.")}<br><b>1.0.0</b> — ${L("Rilis pertama pemeriksa keamanan web SIAP Aman.","First release of the SIAP Aman web security scanner.")}</p></div>
  <div class="card"><h3 style="margin-top:0">${L("Hak cipta","Copyright")}</h3><p class="muted">© 2026 SIAP — Sistem Informasi Akbar Platform. ${L("Seluruh hak cipta dilindungi. Pemeriksaan hanya untuk situs milik pengguna atau yang masuk ruang lingkup program resmi.","All rights reserved. Scans are only for sites owned by the user or within an official program's scope.")}</p></div>`;
  api("/api/config").then(c=>{ const v=$("appVer2"); if(v) v.textContent=c.version||""; }).catch(()=>{});
}
function viewLegal(kind){
  const syarat=`<h2>${L("Syarat Layanan","Terms of Service")}</h2><div class="card"><p>1. ${L("Layanan ini hanya untuk situs milikmu atau yang masuk ruang lingkup program bug bounty resmi/izin tertulis.","This service is only for your own sites or those within an official bug bounty program's scope / written permission.")}</p><p>2. ${L("Pemeriksaan bersifat pasif: hanya membaca respons publik situs.","Scans are passive: they only read the site's public responses.")}</p><p>3. ${L("Kamu bertanggung jawab atas laporan yang kamu kirim dan tindakanmu terhadap situs pihak lain.","You are responsible for the reports you submit and your actions toward third-party sites.")}</p><p>4. ${L("Paket Pro dapat dibatalkan kapan saja; paket Gratis tetap gratis.","Pro can be cancelled anytime; the Free plan stays free.")}</p><p>5. ${L("Kami dapat menghentikan akun yang menyalahgunakan layanan untuk menyerang situs tanpa izin.","We may terminate accounts that misuse the service to attack sites without permission.")}</p></div>`;
  const privasi=`<h2>${L("Kebijakan Privasi","Privacy Policy")}</h2><div class="card"><p>1. ${L("Kami menyimpan email, nama, dan riwayat pemeriksaanmu.","We store your email, name, and scan history.")}</p><p>2. ${L("Kata sandi disimpan teracak (hash), tidak pernah sebagai tulisan biasa.","Passwords are stored hashed, never as plain text.")}</p><p>3. ${L("Data tidak dijual ke pihak lain.","Data is never sold to third parties.")}</p><p>4. ${L("Kamu bisa menghapus akun dan seluruh datamu kapan saja dari halaman Akun Saya.","You can delete your account and all your data anytime from the My Account page.")}</p><p>5. ${L("Pengelolaan data pribadi mengikuti UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi (UU PDP). Kamu berhak mengakses, memperbaiki, mengunduh salinan (portabilitas), dan menghapus data pribadimu; unduhan data dan penghapusan akun tersedia di halaman Akun Saya.","Personal data is handled under Indonesia's Law No. 27 of 2022 on Personal Data Protection (UU PDP). You may access, correct, download a copy (portability), and delete your personal data; data download and account deletion are available on the My Account page.")}</p><p>6. ${L("Data disimpan selama akunmu aktif. Token sesi disimpan dalam bentuk hash dan berakhir dalam 30 hari. Cadangan data dibuat berkala hanya untuk pemulihan.","Data is kept while your account is active. Session tokens are stored hashed and expire within 30 days. Backups are made periodically for recovery only.")}</p><p>7. ${L("Bila terjadi insiden keamanan yang memengaruhi data pribadi, kami memberi tahu pengguna terdampak sesuai ketentuan UU PDP.","If a security incident affects personal data, we notify affected users as required by UU PDP.")}</p></div>`;
  const kontak=`<h2>${L("Kontak","Contact")}</h2><div class="card"><p>${L("Untuk pertanyaan layanan dan keamanan, hubungi kami melalui email pemilik platform SIAP Aman:","For service and security questions, contact us through the SIAP Aman platform owner's email:")} ${CFG.contactEmail?`<a href="mailto:${esc(CFG.contactEmail)}"><b>${esc(CFG.contactEmail)}</b></a>`:L("(email pemilik belum diatur)","(owner email not configured)")}</p><p>${L("Untuk melaporkan celah situs pemerintah tanpa program, kirim ke kontak security.txt situs itu atau ke BSSN di","To report flaws in government sites without a program, send them to that site's security.txt contact or to BSSN at")} <a class="actlink" href="mailto:bantuan70@bssn.go.id"><b>bantuan70@bssn.go.id</b></a>.</p></div>`;
  app.innerHTML = kind==="syarat"?syarat:kind==="privasi"?privasi:kontak;
}
async function initGoogle(){
  const box=$("googleBox"); if(!box) return;
  try{
    const cfg=CFG&&CFG.googleClientId!==undefined?CFG:await api("/api/config");
    if(!cfg.googleClientId){ box.innerHTML=""; return; }
    box.innerHTML=`<div id="gBtn"></div><p class="muted" style="text-align:center">${t("atauEmail")}</p>`;
    const s=document.createElement("script"); s.src="https://accounts.google.com/gsi/client"; s.async=true;
    s.onload=()=>{ google.accounts.id.initialize({ client_id: cfg.googleClientId, callback: async (resp)=>{ const finish=async(code)=>{ const d=await api("/api/auth/google",{method:"POST",body:{credential:resp.credential,code:code||""}}); if(d.need2fa){ box.innerHTML=`<p class="muted">${L("Akunmu memakai verifikasi dua langkah. Masukkan kodenya untuk melanjutkan.","Your account uses two-step verification. Enter the code to continue.")}</p><label for="gTfa">${L("Kode verifikasi dua langkah","Two-step verification code")}</label><input type="text" id="gTfa" inputmode="numeric" autocomplete="one-time-code" placeholder="${L("6 digit dari aplikasi autentikator, atau kode pemulihan","6 digits from your authenticator app, or a recovery code")}"><button id="gTfaGo" type="button">${L("Verifikasi & Masuk","Verify & Log In")}</button>`; $("gTfa").focus(); $("gTfaGo").onclick=async()=>{ try{ await finish($("gTfa").value.trim()); }catch(e){ setErr("err",e.message,"gTfa"); } }; return; } token=d.token; localStorage.setItem("siap_token",token); me=d.user; if(me.lang) setLangSilent(me.lang); location.hash="#/dasbor"; }; try{ await finish(""); }catch(e){ setErr("err",e.message); } } }); const gb=$("gBtn"); const renderG=()=>{ const gb2=$("gBtn"); if(!gb2||!window.google) return; gb2.innerHTML=""; google.accounts.id.renderButton(gb2,{ theme:document.documentElement.dataset.theme==="dark"?"filled_black":"outline", size:"large", width:Math.min(320,Math.floor(gb2.clientWidth)||320), text:"signin_with", locale:LANG==="en"?"en":"id" }); }; renderG(); window._renderGoogleBtn=renderG; };
    document.head.appendChild(s);
  }catch{ box.innerHTML=""; }
}
function setLangSilent(l){ LANG=l==="en"?"en":"id"; document.documentElement.lang=LANG; localStorage.setItem("siap_lang",LANG); }
function updateToast(){ const old=document.querySelector(".toast"); if(old) old.remove(); const d=document.createElement("div"); d.className="toast"; d.setAttribute("role","status"); d.innerHTML=`<span>${L("Versi baru SIAP Aman tersedia.","A new SIAP Aman version is available.")}</span> <button class="ghost" id="swReload" style="width:auto;padding:6px 14px;margin-left:8px">${L("Muat ulang","Reload")}</button>`; document.body.appendChild(d); const b=$("swReload"); if(b) b.onclick=()=>location.reload(); }
function registerSW(){ if("serviceWorker" in navigator){ navigator.serviceWorker.register("/sw.js").then(reg=>{ reg.addEventListener("updatefound",()=>{ const nw=reg.installing; if(nw) nw.addEventListener("statechange",()=>{ if(nw.state==="installed"&&navigator.serviceWorker.controller) updateToast(); }); }); }).catch(()=>{}); } }
window.addEventListener("offline",()=>toast(L("Kamu sedang luring. Sebagian fitur butuh koneksi.","You are offline. Some features need a connection."),true));
window.addEventListener("online",()=>toast(L("Koneksi kembali.","Back online.")));
const EYE_ON='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/></svg>';
const EYE_OFF='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.6 10.6 0 0 1 12 19c-7 0-11-7-11-7a17.6 17.6 0 0 1 4.06-4.94M9.9 4.24A9.5 9.5 0 0 1 12 5c7 0 11 7 11 7a17.7 17.7 0 0 1-2.16 3.19M14.12 14.12A3 3 0 1 1 9.88 9.88"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';
function pwField(id,ph,ac){ return `<div class="pwwrap"><input type="password" id="${id}" placeholder="${ph||L("Kata sandi kamu","Your password")}" autocomplete="${ac||"current-password"}"><button type="button" class="eye" data-eye="${id}" aria-label="${L("Lihat kata sandi","Show password")}">${EYE_OFF}</button></div>`; }
function bindEyes(){ document.querySelectorAll("[data-eye]").forEach(b=>{ b.onclick=()=>{ const i=$(b.dataset.eye); const show=i.type==="password"; i.type=show?"text":"password"; b.innerHTML=show?EYE_ON:EYE_OFF; b.setAttribute("aria-pressed",show?"true":"false"); b.setAttribute("aria-label",show?L("Sembunyikan kata sandi","Hide password"):L("Lihat kata sandi","Show password")); i.focus(); }; }); }
function pwScore(pw){ let sc=0; if(pw.length>=8)sc++; if(pw.length>=12)sc++; if(/[a-z]/.test(pw)&&/[A-Z]/.test(pw))sc++; if(/\d/.test(pw))sc++; if(/[^A-Za-z0-9]/.test(pw))sc++; return Math.min(4,Math.max(0,sc-1)); }
function bindStrength(id,mid){ const i=$(id),m=$(mid); if(!i||!m)return; const labels=LANG==="en"?["Very weak","Weak","Fair","Strong","Very strong"]:["Sangat lemah","Lemah","Sedang","Kuat","Sangat kuat"]; const draw=()=>{ const sc=pwScore(i.value); const bars=i.value?Math.max(1,sc):0; m.innerHTML=[1,2,3,4].map(n=>`<i class="${n<=bars?"on"+Math.max(1,sc):""}"></i>`).join(""); const l=$(mid+"L"); if(l){ l.textContent=i.value?((LANG==="en"?"Password strength: ":"Kekuatan kata sandi: ")+labels[sc]+(sc<4?(LANG==="en"?". Add uppercase letters, numbers, or symbols to make it stronger.":". Tambahkan huruf besar, angka, atau simbol agar lebih kuat."):"")):""; l.style.color=sc<=1?"var(--bad)":sc===2?"var(--warn)":"var(--ok)"; } }; i.addEventListener("input",draw); draw(); }
async function hibpCount(pw){ try{ const buf=await crypto.subtle.digest("SHA-1",new TextEncoder().encode(pw)); const hex=[...new Uint8Array(buf)].map(b=>b.toString(16).padStart(2,"0")).join("").toUpperCase(); const r=await fetch("https://api.pwnedpasswords.com/range/"+hex.slice(0,5)); if(!r.ok) return 0; const txt=await r.text(); for(const line of txt.split("\n")){ const [suf,cnt]=line.trim().split(":"); if(suf===hex.slice(5)) return parseInt(cnt)||0; } return 0; }catch{ return 0; } }
async function assertPwOk(pw){ if(pwScore(pw)<2) throw new Error(L("Kata sandi terlalu lemah. Pakai minimal 8 karakter dengan campuran huruf dan angka.","Password is too weak. Use at least 8 characters mixing letters and numbers.")); const c=await hibpCount(pw); if(c>0) throw new Error(L("Kata sandi ini pernah bocor "+c.toLocaleString("id-ID")+" kali di internet. Demi keamanan, pilih kata sandi lain.","This password has appeared in data breaches "+c.toLocaleString("en-US")+" times. For your safety, choose a different password.")); }
let tsWidgetId=null; let tsTokenVal="";
async function initTurnstile(){ const box=$("tsBox"); if(!box)return; try{ const cfg=CFG&&CFG.turnstileSiteKey!==undefined?CFG:await api("/api/config"); if(!cfg.turnstileSiteKey){ box.innerHTML=""; return; } const render=()=>{ if(!box.isConnected) return; if(tsWidgetId!==null){ try{ turnstile.remove(tsWidgetId); }catch{} tsWidgetId=null; } const fresh=document.createElement("div"); fresh.id="tsBox"; box.replaceWith(fresh); tsTokenVal=""; tsWidgetId=turnstile.render(fresh,{sitekey:cfg.turnstileSiteKey,theme:document.documentElement.dataset.theme==="dark"?"dark":"light",language:LANG==="en"?"en":"id",size:window.innerWidth<640?"compact":"flexible",callback:(t)=>{ tsTokenVal=t; ["err","anonErr"].forEach((id)=>{ const e=$(id); if(e&&/anti-bot/.test(e.textContent)) setErr(id,""); }); },"expired-callback":()=>{ tsTokenVal=""; try{ turnstile.reset(tsWidgetId); }catch{} },"error-callback":()=>{ tsTokenVal=""; }}); }; if(window.turnstile) render(); else { const s=document.createElement("script"); s.src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit"; s.async=true; s.onload=render; document.head.appendChild(s); } }catch{ box.innerHTML=""; } }
function tsToken(){ if(tsTokenVal) return tsTokenVal; try{ return tsWidgetId!==null?turnstile.getResponse(tsWidgetId)||"":""; }catch{ return ""; } }
function tsBelumSiap(errId){ if(CFG&&CFG.turnstileSiteKey&&!tsToken()){ try{ if(tsWidgetId!==null) turnstile.reset(tsWidgetId); }catch{} setErr(errId,L("Verifikasi anti-bot diulang. Tunggu sampai bertuliskan Berhasil, lalu ketuk lagi.","Anti-bot verification restarted. Wait until it says Success, then tap again.")); scrollToEl($("tsBox")); return true; } return false; }
function viewPeriksaEmail(){
  app.innerHTML=`<div class="card" style="max-width:460px;margin:24px auto;text-align:center">
  <div style="color:var(--ok)">${ic("check",44)}</div>
  <h2>${L("Periksa emailmu","Check your email")}</h2>
  <p class="muted">${L("Kami mengirim tautan konfirmasi ke","We sent a confirmation link to")} <b>${esc(me?me.email:L("emailmu","your email"))}</b>. ${L("Ketuk tautan itu untuk mengaktifkan akunmu sepenuhnya. Tautan berlaku 24 jam.","Tap that link to fully activate your account. The link is valid for 24 hours.")}</p>
  ${errBox("err")}<p class="okmsg" id="ok"></p>
  <button id="resend">${L("Kirim ulang email konfirmasi","Resend confirmation email")}</button>
  <div style="height:8px"></div><a class="btn ghost" href="#/dasbor">${L("Lanjut ke Dasbor","Continue to Dashboard")}</a>
  <p class="muted">${L("Tidak menerima email? Periksa folder spam.","Didn't get the email? Check your spam folder.")}</p></div>`;
  $("resend").onclick=async()=>{ setErr("err",""); const d=busy($("resend"),L("Mengirim…","Sending…")); try{ await api("/api/auth/resend-verify",{method:"POST"}); $("ok").textContent=L("Email konfirmasi sudah dikirim ulang.","Confirmation email resent."); }catch(e){ setErr("err",e.message);} d(); };
}
async function viewVerifikasi(){
  const q=new URLSearchParams(location.hash.split("?")[1]||"");
  const tk=q.get("token")||"";
  app.innerHTML=`<div class="card" style="max-width:460px;margin:24px auto;text-align:center"><h2>${L("Mengonfirmasi email…","Confirming email…")}</h2><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:60px"></div></div>`;
  try{ const d=await api("/api/auth/verify",{method:"POST",body:{token:tk}}); if(me){ try{ me=(await api("/api/auth/me")).user; }catch{} }
    app.innerHTML=`<div class="card" style="max-width:460px;margin:24px auto;text-align:center"><div style="color:var(--ok)">${ic("check",44)}</div><h2>${L("Email terkonfirmasi","Email confirmed")}</h2><p class="muted">${d.changed?L("Alamat email akunmu sudah diganti dan terkonfirmasi.","Your account email has been changed and confirmed."):L("Akunmu aktif sepenuhnya. Terima kasih sudah mengonfirmasi.","Your account is fully active. Thanks for confirming.")}</p><a class="btn" href="${me?"#/dasbor":"#/masuk"}">${me?L("Ke Dasbor","Go to Dashboard"):t("masuk")}</a></div>`;
  }catch(e){ app.innerHTML=`<div class="card" style="max-width:460px;margin:24px auto;text-align:center"><h2>${L("Konfirmasi gagal","Confirmation failed")}</h2><p class="err">${esc(e.message)}</p><a class="btn ghost" href="#/akun">${L("Minta tautan baru di Akun Saya","Request a new link in My Account")}</a></div>`; }
}
function viewMasuk(){
  const _q=new URLSearchParams(location.hash.split("?")[1]||"");
  app.innerHTML=`<div class="card" style="max-width:460px;margin:24px auto">
  <h2 style="margin-top:0">${t("masukJudul")}</h2>
  ${_q.get("ok")==="reset"?`<p class="okmsg" role="status">${L("Kata sandi berhasil diganti. Silakan masuk dengan kata sandi baru.","Password changed successfully. Please log in with your new password.")}</p>`:""}
  <div id="googleBox"></div><form id="fMasuk" novalidate>
  <label for="email">Email</label><input type="email" id="email" autocomplete="username" aria-required="true" placeholder="${L("nama@email.com","name@email.com")}">
  <label for="pw">${L("Kata sandi","Password")}</label>${pwField("pw")}
  <div id="tfaBox" style="display:none"><label>${L("Kode verifikasi dua langkah","Two-step verification code")}</label><input type="text" id="tfaCode" inputmode="numeric" autocomplete="one-time-code" placeholder="${L("6 digit dari aplikasi autentikator, atau kode pemulihan","6 digits from your authenticator app, or a recovery code")}"><p class="muted">${L("Akunmu memakai verifikasi dua langkah. Masukkan kodenya untuk melanjutkan.","Your account uses two-step verification. Enter the code to continue.")}</p></div>
  <p><a href="#/lupa" style="color:var(--ok)">${t("lupa")}</a></p>
  <div id="tsBox" style="margin:8px 0"></div>
  ${errBox("err")}
  <button id="go" type="submit">${t("masuk")}</button></form>
  <p class="muted">${t("belumAkun")} <a href="#/daftar" style="color:var(--ok)">${t("daftar")}</a></p></div>`;
  initGoogle(); bindEyes(); initTurnstile();
  let needTfa=false;
  $("fMasuk").onsubmit=async(ev)=>{ ev.preventDefault(); setErr("err",""); if(tsBelumSiap("err")) return; const _g=$("go"); const doneBusy=busy(_g,L("Masuk…","Logging in…")); try{ const body={email:$("email").value,password:$("pw").value,turnstileToken:tsToken()}; if(needTfa){ const code=$("tfaCode").value.trim(); if(!code) throw new Error(L("Kode 2FA diperlukan.","2FA code required.")); body.code=code; } const d=await api("/api/auth/login",{method:"POST",body}); if(d.need2fa){ needTfa=true; doneBusy(); $("tfaBox").style.display="block"; $("go").textContent=L("Verifikasi & Masuk","Verify & Log In"); $("tfaCode").focus(); scrollToEl($("tfaBox")); return; } token=d.token; localStorage.setItem("siap_token",token); me=d.user; location.hash="#/dasbor"; }catch(e){ doneBusy(); setErr("err",e.message,needTfa?"tfaCode":focusErrField(e.code,"pw"));} };
}
function viewDaftar(){
  const planPro=(new URLSearchParams(location.hash.split("?")[1]||"")).get("plan")==="pro";
  app.innerHTML=`<div class="card" style="max-width:460px;margin:24px auto">
  <h2 style="margin-top:0">${t("daftarJudul")}</h2>
  ${planPro?`<p class="muted" style="border:1px solid var(--warn);border-radius:8px;padding:10px">${L("Kamu memilih paket <b>Pro</b>. Pembayaran Pro belum dibuka — akunmu mulai sebagai <b>Gratis</b> dulu, dan kamu akan diberi tahu begitu pembayaran Pro tersedia. Semua fitur Gratis langsung bisa dipakai.","You chose the <b>Pro</b> plan. Pro payment is not open yet — your account starts as <b>Free</b>, and you will be notified when Pro payment becomes available. All Free features work right away.")}</p>`:""}
  <form id="fDaftar" novalidate><label for="name">${L("Nama","Name")}</label><input type="text" id="name" autocomplete="name" aria-required="true" placeholder="${L("Nama lengkap","Full name")}">
  <label for="email">Email</label><input type="email" id="email" autocomplete="email" aria-required="true" placeholder="${L("nama@email.com","name@email.com")}">
  <label>${L("Kata sandi","Password")}</label>${pwField("pw",L("Minimal 8 karakter","At least 8 characters"),"new-password")}
  <p class="muted" style="margin:8px 0 4px;font-size:13px">${L("Kekuatan kata sandi","Password strength")}</p><div class="pwmeter" id="meter"></div><p class="pwlabel" id="meterL"></p>
  <label>${L("Ulangi kata sandi","Repeat password")}</label>${pwField("pw2",L("Ulangi kata sandi kamu","Repeat your password"),"new-password")}
  <div id="tsBox" style="margin:8px 0"></div>
  ${errBox("err")}
  <button id="go" type="submit">${t("daftar")}</button></form>
  <p class="muted">${t("sudahAkun")} <a href="#/masuk" style="color:var(--ok)">${t("masuk")}</a></p></div>`;
  bindEyes(); bindStrength("pw","meter"); initTurnstile();
  $("fDaftar").onsubmit=async(ev)=>{ ev.preventDefault(); setErr("err",""); if($("pw").value!==$("pw2").value) return setErr("err",L("Kata sandi tidak sama.","Passwords do not match."),"pw2"); if(tsBelumSiap("err")) return; const _g=$("go"); const doneBusy=busy(_g,L("Memeriksa kata sandi…","Checking password…")); try{ await assertPwOk($("pw").value); _g.textContent=L("Mendaftar…","Signing up…"); const d=await api("/api/auth/register",{method:"POST",body:{name:$("name").value,email:$("email").value,password:$("pw").value,turnstileToken:tsToken()}}); token=d.token; localStorage.setItem("siap_token",token); me=d.user; location.hash="#/periksa-email"; }catch(e){ doneBusy(); setErr("err",e.message,focusErrField(e.code,"pw"));} };
}
function viewLupa(){
  app.innerHTML=`<div class="card" style="max-width:460px;margin:24px auto">
  <h2 style="margin-top:0">${L("Lupa kata sandi","Forgot password")}</h2>
  <p class="muted">${L("Masukkan email akunmu. Kami kirim tautan untuk membuat kata sandi baru.","Enter your account email. We'll send a link to create a new password.")}</p>
  <form id="fLupa" novalidate><label for="email">Email</label><input type="email" id="email" autocomplete="email" aria-required="true" placeholder="${L("nama@email.com","name@email.com")}">
  ${errBox("err")}<p class="okmsg" id="ok" role="status"></p>
  <button id="go" type="submit">${L("Kirim tautan reset","Send reset link")}</button></form>
  <div style="height:8px"></div><a class="btn ghost" href="#/masuk">${L("Kembali ke Masuk","Back to Log in")}</a></div>`;
  $("fLupa").onsubmit=async(ev)=>{ ev.preventDefault(); setErr("err",""); const _g=$("go"); _g.disabled=true; try{ const d=await api("/api/auth/forgot",{method:"POST",body:{email:$("email").value}}); $("ok").textContent=errT(d.message)+" "+L("Periksa kotak masuk emailmu.","Check your inbox."); _g.disabled=false; }catch(e){ _g.disabled=false; setErr("err",e.message,"email");} };
}
function viewReset(){
  const q=new URLSearchParams(location.hash.split("?")[1]||"");
  const tk=q.get("token")||"";
  app.innerHTML=`<div class="card" style="max-width:460px;margin:24px auto">
  <h2 style="margin-top:0">${L("Buat kata sandi baru","Create a new password")}</h2>
  <form id="fReset" novalidate><label>${L("Kata sandi baru","New password")}</label>${pwField("pw",L("Minimal 8 karakter","At least 8 characters"),"new-password")}
  <div class="pwmeter" id="meter"></div><p class="pwlabel" id="meterL"></p>
  <label>${L("Ulangi kata sandi baru","Repeat new password")}</label>${pwField("pw2",L("Ulangi kata sandi kamu","Repeat your password"),"new-password")}
  ${errBox("err")}
  <button id="go" type="submit">${L("Simpan kata sandi baru","Save new password")}</button></form>
  <p class="muted">${L("Setelah disimpan, kamu diarahkan ke halaman Masuk.","After saving, you'll be taken to the Log in page.")}</p></div>`;
  bindEyes(); bindStrength("pw","meter");
  $("fReset").onsubmit=async(ev)=>{ ev.preventDefault(); setErr("err",""); if($("pw").value!==$("pw2").value) return setErr("err",L("Kata sandi tidak sama.","Passwords do not match."),"pw2"); const _g=$("go"); _g.disabled=true; try{ await assertPwOk($("pw").value); await api("/api/auth/reset",{method:"POST",body:{token:tk,password:$("pw").value}}); location.hash="#/masuk?ok=reset"; }catch(e){ _g.disabled=false; setErr("err",e.message,"pw");} };
}
function trendSvg(points){
  if(!points||points.length<2) return `<p class="muted">${L("Belum cukup data tren. Periksa situs yang sama beberapa kali untuk melihat tren skornya.","Not enough trend data yet. Scan the same site a few times to see its score trend.")}</p>`;
  const w=520,h=190,p=38;
  const xs=points.map((_,i)=>p+i*(w-2*p)/(points.length-1));
  const ys=points.map(pt=>h-p-(pt.score/100)*(h-2*p));
  const line=points.map((_,i)=>`${i?"L":"M"}${xs[i].toFixed(1)},${ys[i].toFixed(1)}`).join(" ");
  const area=line+` L${xs[xs.length-1].toFixed(1)},${h-p} L${xs[0].toFixed(1)},${h-p} Z`;
  const grid=[0,50,100].map(v=>{ const y=h-p-(v/100)*(h-2*p); return `<line x1="${p}" y1="${y}" x2="${w-p}" y2="${y}" stroke="var(--line)" stroke-dasharray="3 4"/><text x="${p-6}" y="${y+4}" fill="var(--muted)" font-size="24" text-anchor="end">${v}</text>`; }).join("");
  const id="tip"+Math.random().toString(36).slice(2,8);
  const spacing=points.length>1?(w-2*p)/(points.length-1):46;
  const tr=Math.max(20,Math.min(46,spacing/2));
  return `<svg viewBox="0 0 ${w} ${h}" style="width:100%" role="img" aria-label="${L("Grafik tren skor","Score trend chart")}: ${points[0].score} → ${points[points.length-1].score}, ${points.length} ${L("pemeriksaan","scans")}">${grid}<path d="${area}" fill="rgba(47,208,140,.14)"/><path d="${line}" fill="none" stroke="var(--ok)" stroke-width="3" stroke-linejoin="round"/>${points.map((pt,i)=>`<circle class="trendpt" cx="${xs[i]}" cy="${ys[i]}" r="${tr}" fill="transparent" style="cursor:pointer" tabindex="0" role="button" aria-label="${L("Skor","Score")} ${pt.score} · ${pt.scannedAt?dtd(pt.scannedAt):L("pemeriksaan ke-","scan #")+(i+1)}" data-tip="${id}" data-tiptext="${L("Skor","Score")} ${pt.score} · ${pt.scannedAt?dtd(pt.scannedAt):L("pemeriksaan ke-","scan #")+(i+1)}"><title>${L("Skor","Score")} ${pt.score}</title></circle><circle cx="${xs[i]}" cy="${ys[i]}" r="5" fill="var(--ok)" pointer-events="none"/>`).join("")}</svg><p class="muted" id="${id}">${t("sentuhTitik")} · ${points[0].score} → ${points[points.length-1].score} (${points.length} ${L("pemeriksaan","scans")})</p>`;
}
function donutSvg(c){
  const total=Math.max(1,c.tinggi+c.sedang+c.rendah+c.lolos);
  const dk=document.documentElement.dataset.theme==="dark"; const parts=[[c.tinggi,dk?"#ff6b6b":"#c62828",sevL("tinggi")],[c.sedang,dk?"#ffb020":"#b26a00",sevL("sedang")],[c.rendah,dk?"#90a4ae":"#546e7a",sevL("rendah")],[c.lolos,dk?"#2fd08c":"#0d7a34",t("lolos")]];
  let a0=-90; const R=70,C=90;
  const arcs=parts.map(([v,col])=>{ const a1=a0+360*v/total; const x0=C+R*Math.cos(a0*Math.PI/180),y0=C+R*Math.sin(a0*Math.PI/180),x1=C+R*Math.cos(a1*Math.PI/180),y1=C+R*Math.sin(a1*Math.PI/180); const large=(a1-a0)>180?1:0; const s=v?`<path d="M${C},${C} L${x0.toFixed(1)},${y0.toFixed(1)} A${R},${R} 0 ${large} 1 ${x1.toFixed(1)},${y1.toFixed(1)} Z" fill="${col}" stroke="var(--card)" stroke-width="2"/>`:""; a0=a1; return s; }).join("");
  return `<div class="donutwrap"><svg viewBox="0 0 180 180" style="width:150px;max-width:100%;height:auto;display:block" role="img" aria-label="${parts.map(([v,,n])=>n+": "+v).join(", ")}">${arcs}<circle cx="${C}" cy="${C}" r="38" fill="var(--card)"/><text x="${C}" y="${C+6}" fill="var(--text)" font-size="20" font-weight="700" text-anchor="middle">${c.lolos+c.tinggi+c.sedang+c.rendah}</text></svg><div>${parts.map(([v,col,n])=>`<div style="margin:6px 0"><span style="display:inline-block;width:12px;height:12px;border-radius:3px;background:${col};margin-right:8px"></span>${n}: <b>${v}</b> <span class="muted">(${Math.round(v/total*100)}%)</span></div>`).join("")}</div></div>`;
}
async function viewDasbor(){
  if(needLogin())return;
  app.innerHTML=`<div class="dashhead"><div><h2 style="margin:0">${L("Halo","Hello")}, ${esc(me.name)}</h2><p class="muted" style="margin:4px 0 0">${esc(me.email)} · ${L("Paket","Plan")} ${planL(me.plan)}</p></div><a class="btn" href="#/periksa">${t("periksaSitus")}</a></div><div id="dash"><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:110px;margin:16px 0 10px"></div><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:220px"></div></div>`;
  try{
    const [d,scans]=await Promise.all([api("/api/dashboard"),api("/api/scans")]);
    const hosts=Object.keys(d.trend||{});
    const total=scans.length;
    const scoreColor=s=>s>=80?"var(--ok)":s>=70?"var(--warn)":"var(--bad)";
    $("dash").innerHTML=`
    ${me.emailVerified===false?`<div class="bannerwarn"><b>${L("Email belum terkonfirmasi.","Email not confirmed yet.")}</b> ${L("Konfirmasi emailmu agar akun aman dan reset kata sandi bisa dipakai.","Confirm your email to keep your account safe and enable password reset.")} <button id="resendV" class="ghost" style="margin-left:8px">${L("Kirim tautan konfirmasi","Send confirmation link")}</button><p class="okmsg" id="okV"></p></div>`:""}
    <div class="kpis">
      <div class="kpi"><div class="kl">${t("skorTerakhir")}</div><div class="kv" style="color:${d.latest?scoreColor(d.latest.score):"var(--muted)"}">${d.latest?d.latest.score+" · "+esc(d.latest.grade):"—"}</div><div class="ks">${d.latest?esc(d.latest.host):L("belum ada pemeriksaan","no scans yet")}</div></div>
      <div class="kpi"><div class="kl">${t("temuanTinggi")}</div><div class="kv" style="color:${d.counts.tinggi?"var(--bad)":"var(--ok)"}">${d.latest?d.counts.tinggi:"—"}</div><div class="ks">${d.counts.tinggi?L("perlu segera diperbaiki","needs immediate fixing"):L("tidak ada yang mendesak","nothing urgent")}</div></div>
      <div class="kpi"><div class="kl">${t("bulanIni")}</div><div class="kv">${d.used}${d.limit?` <span style="font-size:16px;color:var(--muted)">/ ${d.limit}</span>`:""}</div><div class="ks">${d.limit?L("paket Gratis","Free plan"):L("tanpa batas (Pro)","unlimited (Pro)")}</div>${d.limit?`<div class="usagebar"><div style="width:${Math.min(100,d.used/d.limit*100)}%"></div></div>`:""}</div>
      <div class="kpi"><div class="kl">${t("totalPeriksa")}</div><div class="kv">${total}</div><div class="ks">${L("sejak bergabung","since joining")}</div></div>
    </div>
    <div id="notifBox"></div>
    ${d.latest?`<div class="dashgrid">
      <div class="card"><h3 style="margin-top:0">${t("trenSkor")} ${esc(d.latest.host)}</h3>${trendSvg(d.trend[d.latest.host]||[])}</div>
      <div class="card"><h3 style="margin-top:0">${t("temuanTerakhir")}</h3>${donutSvg(d.counts)}<p class="muted">${esc(d.latest.target)} · ${dtd(d.latest.scannedAt)}</p></div>
    </div>
    ${hosts.filter(hst=>hst!==d.latest.host).map(hst=>`<div class="card"><h3 style="margin-top:0">${t("trenSkor")} ${esc(hst)}</h3>${trendSvg(d.trend[hst])}</div>`).join("")}
    <div class="card recent"><h3 style="margin-top:0">${t("periksaTerbaru")}</h3>
      ${scans.slice(0,5).map(s=>`<a href="#/hasil?id=${s.id}"><span><b>${esc(s.host)}</b><br><span class="muted">${dts(s.scannedAt)}</span></span><span class="rs" style="color:${scoreColor(s.score)}">${s.score} · ${esc(s.grade)}</span></a>`).join("")}
      ${total>5?`<p class="muted"><a href="#/riwayat" style="color:var(--ok)">${L("Lihat semua riwayat","View all history")}</a></p>`:""}
    </div>`:`<div class="card"><h3 style="margin-top:0">${L("Belum ada pemeriksaan","No scans yet")}</h3><p class="muted">${L("Periksa situs pertamamu untuk melihat skor, tren, dan temuannya di sini.","Scan your first site to see its score, trend, and findings here.")}</p><a class="btn" href="#/periksa">${L("Periksa Situs","Scan a Site")}</a></div>`}`;
    const rv=$("resendV"); if(rv) rv.onclick=async()=>{ try{ await api("/api/auth/resend-verify",{method:"POST"}); $("okV").textContent=L("Tautan konfirmasi sudah dikirim. Periksa emailmu.","Confirmation link sent. Check your email."); }catch(e){ $("okV").textContent=e.message; } };
    loadNotifs();
  }catch(e){ $("dash").innerHTML=errHtml(e); }
}
async function loadNotifs(){
  const box=$("notifBox"); if(!box) return;
  try{ const d=await api("/api/notifications"); const unread=d.notifications.filter(n=>!n.read);
    if(!d.notifications.length) return;
    box.innerHTML=`<div class="card"><h3 style="margin-top:0">${t("notif")}${unread.length?` (${unread.length})`:""}</h3>${d.notifications.slice(0,5).map(n=>`<div class="row"><div class="t">${esc(LANG==="en"?(n.titleEn||n.title):n.title)}</div><span class="muted">${esc(LANG==="en"?(n.bodyEn||n.body):n.body)} · ${dts(n.at)}</span></div>`).join("")}${unread.length?`<button class="ghost" id="btnNotifRead">${L("Tandai sudah dibaca","Mark all read")}</button>`:""}</div>`;
    const b=$("btnNotifRead"); if(b) b.onclick=async()=>{ await api("/api/notifications/read",{method:"POST"}); loadNotifs(); };
  }catch{}
}
function viewPeriksa(){
  if(needLogin())return;
  app.innerHTML=`${closeBtn("/dasbor")}
  <h2>${L("Pemeriksa Keamanan","Security Scanner")}</h2>
  <div class="card">
    <form id="fPeriksa" novalidate><label for="url">${t("alamatSitus")}</label><input type="text" id="url" inputmode="url" autocomplete="url" aria-required="true" placeholder="${L("contoh: situs.go.id","e.g. example.com")}">
    <label class="check"><input type="checkbox" id="auth"> ${L("Saya menyatakan situs ini milik saya atau masuk ruang lingkup program bug bounty resmi.","I confirm this site is mine or within an official bug bounty program's scope.")}</label>
    ${errBox("err")}
    <button id="go" type="submit">${t("periksaSekarang")}</button></form>
    <p class="muted" id="quotaInfo"></p>
  </div>`;
  api("/api/auth/me").then(d=>{ const u=d.user||{}; const q=$("quotaInfo"); if(q) q.textContent=u.plan==="pro"?L("Paket Pro: pemeriksaan tanpa batas.","Pro plan: unlimited scans."):L("Paket Gratis: ","Free plan: ")+(u.scansThisMonth??0)+L(" dari 10 pemeriksaan bulan ini terpakai."," of 10 scans used this month."); }).catch(()=>{});
  $("fPeriksa").onsubmit=async(ev)=>{
    ev.preventDefault();
    setErr("err","");
    if(!$("url").value.trim()) return setErr("err",L("Masukkan alamat situs dulu.","Enter a site address first."),"url");
    if(!$("auth").checked) return setErr("err",L("Centang pernyataan izin dulu.","Tick the authorization statement first."),"auth");
    const doneBusy=busy($("go"),L("Memulai…","Starting…"));
    try{
      const d=await api("/api/scan/start",{method:"POST",body:{url:$("url").value,authorized:true}});
      location.hash="#/melacak?job="+d.jobId+"&target="+encodeURIComponent($("url").value);
    }catch(e){ doneBusy(); setErr("err",e.message,"url"); }
  };
}
function viewMelacak(){
  if(needLogin())return;
  const q=new URLSearchParams(location.hash.split("?")[1]||"");
  const jobId=q.get("job"); const target=q.get("target")||"";
  app.innerHTML=`${closeBtn("/dasbor")}
  <h2>${L("Sedang memeriksa","Scanning")} ${esc(target)}</h2>
  <div class="ringwrap">
    <div class="ring"><svg id="ringSvg" width="190" height="190" viewBox="0 0 190 190" role="img" aria-label="${L("Kemajuan pemeriksaan","Scan progress")} 0%"><circle cx="95" cy="95" r="82" fill="none" stroke="var(--line)" stroke-width="13"/><circle id="ringArc" cx="95" cy="95" r="82" fill="none" stroke="var(--ok)" stroke-width="13" stroke-linecap="round" stroke-dasharray="515" stroke-dashoffset="515"/></svg><div class="ringnum"><b id="ringPct">0%</b><span>${t("selesai")}</span></div></div>
    <div class="ringsteps"><p class="muted" id="pct" role="status">${L("Menyiapkan…","Preparing…")}</p><ul class="steps" id="steps"></ul></div>
  </div>
  ${errBox("err")}
  <button class="danger" id="cancel">${t("batalkan")}</button>`;
  const renderSteps=(d)=>{
    $("ringArc").style.strokeDashoffset=String(515-(515*d.percent/100));
    $("ringPct").textContent=d.percent+"%"; const rs=$("ringSvg"); if(rs) rs.setAttribute("aria-label",L("Kemajuan pemeriksaan","Scan progress")+" "+d.percent+"%");
    $("pct").textContent=(LANG==="en"?(d.stepLabelEn||d.stepLabel):d.stepLabel)+"…";
    const steps=LANG==="en"?(d.stepsEn||d.steps):d.steps;
    $("steps").innerHTML=steps.map((s,i)=>`<li class="${i<d.stepIndex||d.status==="selesai"?"done":i===d.stepIndex?"now":""}"><span class="stic">${i<d.stepIndex||d.status==="selesai"?"✓":i===d.stepIndex?"●":""}</span>${esc(s)}</li>`).join("");
  };
  const poll=async()=>{
    try{
      const d=await api("/api/scan/job/"+jobId);
      renderSteps(d);
      if(d.status==="selesai"){ clearInterval(pollTimer); location.hash="#/hasil?id="+d.resultId; }
      else if(d.status==="gagal"){ clearInterval(pollTimer); const ra=$("ringArc"); if(ra) ra.style.stroke="var(--bad)"; $("ringPct").textContent=L("Gagal","Failed"); $("pct").textContent=L("Pemeriksaan gagal.","Scan failed."); setErr("err",L("Pemeriksaan gagal: ","Scan failed: ")+errT(d.error||L("situs tidak merespons","the site did not respond"))); scrollToEl($("err")); $("cancel").classList.remove("danger"); $("cancel").textContent=L("Kembali ke Dasbor","Back to Dashboard"); $("cancel").onclick=()=>location.hash="#/dasbor"; }
      else if(d.status==="dibatalkan"){ clearInterval(pollTimer); location.hash="#/dasbor"; }
    }catch(e){ clearInterval(pollTimer); setErr("err",e.message); scrollToEl($("err")); }
  };
  poll(); pollTimer=setInterval(poll,900);
  $("cancel").onclick=async()=>{ const d=busy($("cancel"),L("Membatalkan…","Cancelling…")); await api("/api/scan/job/"+jobId+"/cancel",{method:"POST"}).catch(()=>{}); clearInterval(pollTimer); location.hash="#/dasbor"; };
}
function reportHtml(r){
  const sevUp=f=>LANG==="en"?({tinggi:"HIGH",sedang:"MEDIUM",rendah:"LOW"}[f.severity]||f.severity.toUpperCase()):f.severity.toUpperCase();
  const rows=r.findings.filter(f=>f.status==="gagal"||f.status==="peringatan").map(f=>`<h3>[${esc(sevUp(f))}] ${esc(fTitle(f))}</h3><p><b>Detail:</b> ${esc(fDetail(f))}</p><p><b>${L("Bukti","Evidence")}:</b> ${esc(fEv(f))}</p><p><b>${L("Dampak","Impact")}:</b> ${esc(fImpact(f))}</p><p><b>${L("Perbaikan","Fix")}:</b> ${esc(fFix(f))}</p>`).join("");
  return `<html><head><meta charset="utf-8"><title>${L("Laporan SIAP Aman","SIAP Aman Report")}</title></head><body><h1>${L("Laporan Temuan Keamanan Web — SIAP Aman","Web Security Findings Report — SIAP Aman")}</h1><p>${L("Situs","Site")}: ${esc(r.target)}<br>${L("Tanggal","Date")}: ${esc(r.scannedAt)}<br>${L("Skor","Score")}: ${r.score}/100 (${L("nilai","grade")} ${esc(r.grade)})</p>${rows}<p>${L("Pemeriksaan dilakukan secara pasif/non-intrusif dalam ruang lingkup program bug bounty resmi.","This scan was passive/non-intrusive, within an official bug bounty program scope.")}</p></body></html>`;
}
function download(name,content,type){
  const a=document.createElement("a"); a.href=URL.createObjectURL(new Blob([content],{type})); a.download=name; a.click();
}
let _badgeHtml="", _badgeMd="";
function findingsBlock(r){
  const order={gagal:0,peringatan:1,info:2,lolos:3};
  const sorted=[...r.findings].sort((a,b)=>(order[a.status]??9)-(order[b.status]??9));
  const cnt=st=>r.findings.filter(f=>f.status===st).length;
  const label={lolos:t("lolos"),gagal:t("gagal"),peringatan:t("peringatan"),info:t("info")};
  const row=f=>`<div class="row" data-st="${f.status}"><div class="t">${esc(fTitle(f))}</div><span class="st-${f.status}">${statusIc(f.status)} ${label[f.status]}</span>${f.severity!=="-"?` <span class="muted">· ${t("tingkat")}: <span class="sev-${f.severity}">${sevL(f.severity)}</span></span>`:""}<div class="muted">${esc(fDetail(f))}</div>${f.owasp?`<div class="muted" style="font-size:12px;margin-top:6px">OWASP ${esc(f.owasp)}</div>`:""}${f.evidence?`<details><summary>${t("bukti")}</summary><pre class="ev">${esc(fEv(f))}</pre></details>`:""}${f.impact?`<details><summary>${t("dampak")}</summary><p class="muted">${L("Dampak","Impact")}: ${esc(fImpact(f))}</p><p class="muted">${L("Perbaikan","Fix")}: ${esc(fFix(f))}</p></details>`:""}</div>`;
  return `<div class="filtrow sticky" role="group" aria-label="${L("Saring temuan","Filter findings")}"><button data-filt="semua" class="on" aria-pressed="true">${L("Semua","All")} ${sorted.length}</button><button data-filt="gagal" aria-pressed="false">${label.gagal} ${cnt("gagal")}</button><button data-filt="peringatan" aria-pressed="false">${label.peringatan} ${cnt("peringatan")}</button><button data-filt="lolos" aria-pressed="false">${label.lolos} ${cnt("lolos")}</button>${cnt("info")?`<button data-filt="info" aria-pressed="false">${label.info} ${cnt("info")}</button>`:""}</div>
  <p class="muted" id="filtInfo" role="status">${L("Menampilkan","Showing")} ${sorted.length} ${L("temuan","findings")}</p>
  <p class="muted" id="filtEmpty" style="display:none">${L("Tidak ada temuan pada kategori ini.","No findings in this category.")}</p>
  <div id="findList">${sorted.map(row).join("")}</div>`;
}
function bindFindingsFilter(){
  document.querySelectorAll("[data-filt]").forEach(b=>b.onclick=()=>{ document.querySelectorAll("[data-filt]").forEach(x=>{ x.classList.toggle("on",x===b); x.setAttribute("aria-pressed",x===b?"true":"false"); }); const f=b.dataset.filt; let shown=0; document.querySelectorAll("#findList .row").forEach(rw=>{ const vis=(f==="semua"||rw.dataset.st===f); rw.style.display=vis?"":"none"; if(vis) shown++; }); const fe=$("filtEmpty"); if(fe) fe.style.display=shown?"none":""; const fi=$("filtInfo"); if(fi) fi.textContent=L("Menampilkan","Showing")+" "+shown+" "+L("temuan","findings"); });
}
function badgeCardHtml(publicId){
  const base=location.origin;
  const imgUrl=base+"/badge/"+publicId+".svg";
  const pageUrl=base+"/r/"+publicId;
  const _alt=L("Skor Keamanan SIAP Aman","SIAP Aman Security Score");
  const html=`<a href="${pageUrl}"><img src="${imgUrl}" alt="${_alt}"></a>`;
  const md=`[![${_alt}](${imgUrl})](${pageUrl})`;
  _badgeHtml=html; _badgeMd=md;
  return `<div class="card noprint"><h3 style="margin-top:0">${L("Bagikan & badge skor","Share & score badge")}</h3>
  <p class="muted">${L("Tautan publik hasil ini:","Public link to this result:")}</p>
  <div class="btnrow"><input type="text" id="pubLink" readonly aria-label="${L("Tautan publik hasil ini","Public link to this result")}" value="${pageUrl}" style="flex:2"><button class="ghost" id="copyLink" style="flex:1">${L("Salin tautan","Copy link")}</button></div>
  <p class="muted">${L("Badge hidup untuk dipasang di situsmu (skor terbarui otomatis):","Live badge to embed on your site (score updates automatically):")}</p>
  <p><img src="${imgUrl}" alt="SIAP Aman badge" style="height:28px"></p>
  <div class="btnrow"><button class="ghost" id="copyHtml">${L("Salin kode HTML","Copy HTML code")}</button><button class="ghost" id="copyMd">${L("Salin Markdown","Copy Markdown")}</button></div>
  <p class="okmsg" id="shareOk"></p></div>`;
}
function bindBadgeCard(){
  const cp=async(txt,btn)=>{ try{ await navigator.clipboard.writeText(txt); const o=$("shareOk"); if(o) o.textContent=L("Tersalin.","Copied."); }catch{ toast(L("Penyalinan otomatis ditolak peramban. Salin manual dari kolom tautan.","Automatic copy was blocked by the browser. Copy manually from the link field."),true); const pl=$("pubLink"); if(pl){ pl.focus(); pl.select(); } } };
  const cl=$("copyLink"); if(cl) cl.onclick=()=>cp($("pubLink").value,cl);
  const ch=$("copyHtml"); if(ch) ch.onclick=()=>cp(_badgeHtml,ch);
  const cm=$("copyMd"); if(cm) cm.onclick=()=>cp(_badgeMd,cm);
}
async function viewPublic(publicId){
  app.innerHTML=`<div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:110px;margin-bottom:10px"></div><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:220px"></div>`;
  try{
    const r=await api("/api/public/scans/"+publicId);
    const label={lolos:t("lolos"),gagal:t("gagal"),peringatan:t("peringatan"),info:t("info")};
    app.innerHTML=`<h2>${L("Hasil Pemeriksaan","Scan Result")} — ${esc(r.host)}</h2>
    <div class="card"><div class="score"><div class="num">${r.score}<span style="font-size:15px;color:var(--muted)">/100</span></div><div><div class="grade">${L("Nilai","Grade")} ${esc(r.grade)} — ${gradeL(r.score)}</div><div class="muted">${esc(r.target)} · ${dts(r.scannedAt)}</div>${r.cert?`<div class="muted">${L("Sertifikat","Certificate")}: ${esc(r.cert.issuer)}, ${L("berlaku sampai","valid until")} ${esc(locTgl(r.cert.validTo))}</div>`:""}</div></div></div>
    <div class="card noprint" id="hasilActions"><div class="btnrow"><button class="ghost" id="pubCopyTop">${L("Salin tautan","Copy link")}</button><a class="btn" href="#/">${L("Periksa situsmu gratis","Scan your site free")}</a></div></div>
    <div class="card"><h3 style="margin-top:0">${t("detail")}</h3>
    ${findingsBlock(r)}
    </div>
    <div class="card" style="border-left:4px solid var(--ok)"><h3 style="margin-top:0">${L("Skor Lapisan Standar","Standard-Layer Score")}</h3><p class="muted">${L("Skor ini menilai fondasi keamanan situs (lapisan standar) dari hingga 41 pemeriksaan pasif. Skor bagus berarti fondasi rapi\u00A0— bukan jaminan bebas celah dalam.","This score rates the site security foundation (the standard layer) across up to 41 passive checks. A good score means a tidy foundation\u00A0— not a guarantee against deep flaws.")}</p></div>
    ${badgeCardHtml(r.publicId)}
    <div class="card" style="text-align:center"><h3 style="margin-top:0">${L("Periksa situsmu gratis","Scan your site for free")}</h3><p class="muted">${L("Hingga 41 pemeriksaan keamanan pasif dalam hitungan detik — tanpa daftar.","Up to 41 passive security checks in seconds — no signup.")}</p><a class="btn" href="#/">${L("Mulai Gratis","Start Free")}</a></div>`;
    bindBadgeCard(); bindFindingsFilter(); focusHeading();
    const pct2=$("pubCopyTop"); if(pct2) pct2.onclick=()=>copyText(location.origin+"/r/"+r.publicId);
  }catch(e){ app.innerHTML=`<div class="card"><h2>${L("Hasil tidak ditemukan","Result not found")}</h2><p class="muted">${esc(e.message)}</p><a class="btn" href="#/">${L("Ke Beranda","Go Home")}</a></div>`; }
}
async function viewHasil(){
  if(needLogin())return;
  const q=new URLSearchParams(location.hash.split("?")[1]||"");
  app.innerHTML=`<div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:110px;margin-bottom:10px"></div><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:220px"></div>`;
  try{
    const r=await api("/api/scans/"+q.get("id"));
    const label={lolos:t("lolos"),gagal:t("gagal"),peringatan:t("peringatan"),info:t("info")};
    app.innerHTML=`<div class="print-head"><img src="/logo-wordmark.webp" alt="SIAP Aman"><div class="ph-meta">${L("Laporan Pemeriksaan Keamanan Web","Web Security Scan Report")}<br>${esc(r.target)}<br>${dts(r.scannedAt)}</div></div>${closeBtn("/dasbor")}
    <h2>${t("hasil")}</h2>
    <div class="card"><div class="score"><div class="num">${r.score}<span style="font-size:15px;color:var(--muted)">/100</span></div><div><div class="grade">${L("Nilai","Grade")} ${esc(r.grade)} — ${gradeL(r.score)}</div><div class="muted">${esc(r.target)} · ${dts(r.scannedAt)}</div>${r.cert?`<div class="muted">${L("Sertifikat","Certificate")}: ${esc(r.cert.issuer)}, ${L("berlaku sampai","valid until")} ${esc(locTgl(r.cert.validTo))}</div>`:""}</div></div></div>
    <div class="card noprint" id="hasilActions"><div class="btnrow"><button id="pdfTop">${ic("download")} ${L("Cetak / PDF","Print / PDF")}</button><button class="ghost" id="copyTop">${t("salin")}</button><button class="ghost" id="againTop">${t("periksaLain")}</button></div><div class="btnrow"><button class="danger" id="delHasil">${L("Hapus hasil ini","Delete this result")}</button></div></div>
    <div class="card"><h3 style="margin-top:0">${t("detail")}</h3>
    ${findingsBlock(r)}
    </div>
    <div class="card" style="border-left:4px solid var(--ok)"><h3 style="margin-top:0">${L("Skor Lapisan Standar","Standard-Layer Score")}</h3><p class="muted">${L("Skor ini menilai fondasi keamanan situs (lapisan standar). <b>Lapisan standar yang buruk berarti lapisan dalam hampir pasti lebih buruk.</b> Skor bagus berarti fondasi rapi\u00A0— bukan jaminan bebas celah dalam. Untuk pemeriksaan dalam, lanjutkan ke uji penetrasi atau program bug bounty resmi.","This score rates the site security foundation (the standard layer). <b>A poor standard layer means deeper layers are almost certainly worse.</b> A good score means a tidy foundation\u00A0— not a guarantee against deep flaws. For deep testing, continue with penetration testing or an official bug bounty program.")}</p></div>
  ${r.changes?`<div class="card"><h3 style="margin-top:0">${t("perubahan")}</h3><p class="muted">${t("skorTerakhir")}: ${r.changes.prevScore} → ${r.score} (${r.changes.scoreDelta>=0?"+":""}${r.changes.scoreDelta})</p>${r.changes.fixedFindings.map(x=>`<div style="color:var(--ok)">${ic("check")} <b>${t("diperbaiki")}</b> · ${esc(chTitle(x))}</div>`).join("")}${r.changes.newFindings.map(x=>`<div style="color:var(--bad)">${ic("x")} <b>${t("baru")}</b> · ${esc(chTitle(x))}</div>`).join("")}${(r.changes.severityChanges||[]).map(x=>`<div style="color:var(--warn)">${ic("alert")} <b>${L("BERUBAH","CHANGED")}</b> · ${esc(chTitle(x))}: ${sevL(x.from)} → ${sevL(x.to)}</div>`).join("")}${!r.changes.fixedFindings.length&&!r.changes.newFindings.length&&!(r.changes.severityChanges||[]).length?`<p class="muted">${L("Tidak ada perubahan dari pemeriksaan sebelumnya.","No changes from the previous scan.")}</p>`:""}</div>`:""}
    ${r.tls&&r.tls.probed?`<div class="card"><h3 style="margin-top:0">${t("detailTls")}</h3>${r.tls.versions.map(v=>`<div class="row"><div class="t">${esc(v.name)}</div><span class="${v.supported?(v.name==="TLS 1.0"||v.name==="TLS 1.1"?"st-gagal":"st-lolos"):"muted"}">${v.supported?ic("check")+" "+L("didukung","supported"):"—"}</span></div>`).join("")}${r.tls.cipher?`<div class="row"><div class="t">Cipher</div><span class="muted">${esc(r.tls.cipher.name)} · ${esc(r.tls.cipher.version)}</span></div>`:""}${r.tls.chain?`<div class="row"><div class="t">${L("Rantai sertifikat","Certificate chain")}</div><span class="muted">${r.tls.chain} ${L("sertifikat","certificates")}</span></div>`:""}${r.cert?`<div class="row"><div class="t">${L("Kedaluwarsa","Expires")}</div><span class="${r.cert.daysLeft<=60?"st-peringatan":"muted"}">${esc(locTgl(r.cert.validTo))} (${r.cert.daysLeft} ${L("hari lagi","days left")})</span></div>`:""}</div>`:""}
    ${r.publicId?`<div class="card noprint"><h3 style="margin-top:0">${L("Tautan publik","Public link")}</h3><label class="check"><input type="checkbox" id="pubToggle" ${r.isPublic!==false?"checked":""}> ${L("Hasil ini bisa dibuka siapa pun yang punya tautannya","Anyone with the link can open this result")}</label><p class="okmsg" id="pubOk"></p></div>`:""}
    <div id="badgeWrap">${r.publicId&&r.isPublic!==false?badgeCardHtml(r.publicId):""}</div>
    <div class="card noprint"><h3 style="margin-top:0">${L("Unduh laporan","Download report")}</h3>
      <div class="btnrow"><button id="pdf">${ic("download")} ${L("Cetak / PDF","Print / PDF")}</button><button id="word" class="ghost">${ic("download")} ${t("unduhWord")}</button></div>
      <div class="btnrow"><button id="copy" class="ghost">${t("salin")}</button></div>
      <div class="btnrow"><button id="txt" class="ghost">${L("Unduh .txt","Download .txt")}</button><button id="again" class="ghost">${t("periksaLain")}</button></div>
    </div>`;
    const reportTxt=LANG==="en"?(r.reportEn||r.report):r.report;
    bindBadgeCard(); bindFindingsFilter(); focusHeading();
    const doPrint=()=>{ toast(L("Membuka pratinjau cetak…","Opening print preview…")); window.print(); };
    $("pdf").onclick=doPrint; const pt2=$("pdfTop"); if(pt2) pt2.onclick=doPrint;
    $("word").onclick=()=>{ download("laporan-siap-aman.doc",reportHtml(r),"application/msword"); toast(L("Laporan Word diunduh.","Word report downloaded.")); };
    $("txt").onclick=()=>{ download("laporan-siap-aman.txt",reportTxt,"text/plain"); toast(L("Laporan .txt diunduh.",".txt report downloaded.")); };
    $("copy").onclick=async()=>{ try{ await navigator.clipboard.writeText(reportTxt); $("copy").textContent=L("Tersalin","Copied"); setTimeout(()=>$("copy").textContent=t("salin"),1500); }catch{ toast(L("Penyalinan otomatis ditolak peramban. Unduh laporan .txt sebagai gantinya.","Automatic copy was blocked by the browser. Download the .txt report instead."),true); } };
    $("again").onclick=()=>location.hash="#/periksa";
    const at2=$("againTop"); if(at2) at2.onclick=()=>location.hash="#/periksa";
    const ct2=$("copyTop"); if(ct2) ct2.onclick=()=>copyText(reportTxt,L("Laporan tersalin.","Report copied."));
    const dh=$("delHasil"); if(dh) dh.onclick=async()=>{ if(await confirmDialog(L("Hapus hasil pemeriksaan ini? Tautan publik dan lencananya ikut mati.","Delete this scan result? Its public link and badge will stop working too."))){ const d=busy(dh,L("Menghapus…","Deleting…")); try{ await api("/api/scans/"+r.id,{method:"DELETE"}); toast(L("Hasil pemeriksaan dihapus.","Scan result deleted.")); location.hash="#/riwayat"; }catch(e){ d(); toast(e.message,true); } } };
    const pt=$("pubToggle");
    if(pt) pt.onchange=async()=>{ try{ await api("/api/scans/"+r.id+"/public",{method:"POST",body:{isPublic:pt.checked}}); $("pubOk").textContent=pt.checked?L("Tautan publik aktif.","Public link active."):L("Tautan publik dinonaktifkan.","Public link disabled."); const bw=$("badgeWrap"); if(bw){ bw.innerHTML=pt.checked&&r.publicId?badgeCardHtml(r.publicId):""; if(pt.checked){ bindBadgeCard(); scrollToEl(bw); } } }catch(e){ pt.checked=!pt.checked; toast(e.message,true); } };
  }catch(e){ app.innerHTML=errHtml(e); }
}
async function viewRiwayat(){
  if(needLogin())return;
  app.innerHTML=`<h2>${t("riwayatJudul")}</h2><div id="list"><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:90px;margin-bottom:12px"></div><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:90px"></div></div>`;
  try{
    const list=await api("/api/scans");
    if(!list.length){ $("list").innerHTML=`<div class="card"><b>${L("Belum ada pemeriksaan","No scans yet")}</b><p class="muted">${L("Riwayatmu masih kosong. Periksa situs pertamamu sekarang.","Your history is empty. Scan your first site now.")}</p><a class="btn" href="#/periksa">${L("Periksa Situs","Scan a Site")}</a></div>`; return; }
    $("list").innerHTML=list.map(s=>`<div class="card"><div class="t">${esc(s.target)}</div><div class="muted">${L("Skor","Score")} ${s.score}/100 (${L("nilai","grade")} ${esc(s.grade)}) · ${dts(s.scannedAt)}</div><div class="btnrow"><a class="btn ghost" href="#/hasil?id=${s.id}">${L("Buka hasil","Open result")}</a><button class="danger" data-del="${s.id}">${L("Hapus","Delete")}</button></div></div>`).join("");
    document.querySelectorAll("[data-del]").forEach(b=>b.onclick=async()=>{ if(await confirmDialog(LANG==="en"?"Delete this scan result?":"Hapus hasil pemeriksaan ini?")){ await api("/api/scans/"+b.dataset.del,{method:"DELETE"}); toast(L("Hasil pemeriksaan dihapus.","Scan result deleted.")); viewRiwayat(); } });
  }catch(e){ $("list").innerHTML=errHtml(e); }
}


async function viewKisah(){
  app.innerHTML=`<h2>${L("Kisah Nyata & Berita Cyber","Real Stories & Cyber News")}</h2><p class="muted">${L("Fakta nyata untuk memotivasi: pemburu bug bounty yang berhasil, insiden besar yang pernah terjadi, dan berita keamanan siber terbaru yang diperbarui otomatis setiap hari.","Real facts to motivate you: successful bug bounty hunters, major incidents that happened, and the latest cybersecurity news auto-updated every day.")}</p><div id="kisahBox"><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:120px;margin-bottom:12px"></div><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:200px;margin-bottom:12px"></div><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:140px"></div></div>`;
  let d=null;
  try{ d=await api("/api/stories"); }catch(e){ $("kisahBox").innerHTML=errHtml(e); return; }
  const card=(st)=>`<div class="card"><div class="storyhead"><h3>${esc(L(st.title,st.titleEn))}</h3><span class="amt">${esc(L(st.amount,st.amountEn))}</span></div><p class="muted">${esc(L(st.body,st.bodyEn))}</p><p class="muted">${st.year} · ${L("Sumber","Source")}: ${esc(st.source)} · <a class="actlink" href="${esc(safeUrl(st.url))}" target="_blank" rel="noopener noreferrer">${L("Baca sumbernya","Read the source")} ↗</a></p></div>`;
  $("kisahBox").innerHTML=`
  <h3>${L("Pemburu Bug Bounty Berhasil","Successful Bug Bounty Hunters")}</h3>
  ${d.stories.filter(x=>x.cat==="hunter").map(card).join("")}
  <h3>${L("Insiden Nyata — Kenapa Keamanan Penting","Real Incidents — Why Security Matters")}</h3>
  ${d.stories.filter(x=>x.cat==="incident").map(card).join("")}
  <h3>${L("Berita Cyber Terbaru","Latest Cyber News")}</h3>
  <div class="card"><p class="muted">${d.newsUpdatedAt?L("Terakhir diperbarui otomatis: ","Last auto-updated: ")+dts(d.newsUpdatedAt):L("Berita belum dimuat.","News not loaded yet.")} ${token?`<button class="ghost" id="newsRefresh" style="width:auto;padding:6px 14px">${L("Perbarui berita","Refresh news")}</button>`:""}</p>
  ${d.news.length?d.news.map(n=>`<div class="newsrow"><a href="${esc(safeUrl(n.url))}" target="_blank" rel="noopener noreferrer"><b>${esc(n.title)}</b></a><div class="src">${esc(n.source)}${n.date?" · "+dtd(n.date):""}</div></div>`).join(""):`<p class="muted">${L("Berita belum tersedia; coba perbarui lagi nanti.","News unavailable; try refreshing later.")}</p>`}
  </div>
  <div class="card" style="border-left:4px solid var(--warn)"><h3 style="margin-top:0">${L("Garis batasnya jelas","The line is clear")}</h3><p class="muted">${L("Semua kisah sukses di atas terjadi lewat program resmi dan izin. Membobol tanpa izin berisiko pidana (UU ITE) — Tommy DeVoss membuktikannya dari sisi penjara sebelum beralih legal. Mulai perjalananmu di halaman Belajar.","Every success story above happened through official programs and permission. Breaking in without permission risks criminal charges (UU ITE) — Tommy DeVoss proved it from the prison side before going legal. Start your journey on the Learn page.")}</p><p><a href="#/belajar">${L("Mulai Belajar","Start Learning")} →</a></p></div>`;
  const nb=$("newsRefresh"); if(nb) nb.onclick=async()=>{ const d=busy(nb,L("Memperbarui…","Refreshing…")); const y=window.scrollY; try{ await api("/api/stories/refresh",{method:"POST",body:{}}); await viewKisah(); window.scrollTo(0,y); toast(L("Berita diperbarui.","News refreshed.")); }catch(e){ d(); toast(e.message,true); } };
}

async function viewBelajar(){
  app.innerHTML=`<h2>${L("Belajar Keamanan Siber","Learn Cybersecurity")}</h2><p class="muted">${L("Jalur lengkap dari awam sampai profesional keamanan siber. Centang materi yang sudah selesai — kemajuanmu tersimpan. Tautan diperiksa otomatis setiap hari; bila tautan utama mati, aplikasi otomatis memakai tautan cadangan atau versi arsip.","A complete path from beginner to cybersecurity professional. Tick finished material — your progress is saved. Links are checked automatically every day; if a main link dies, the app automatically uses a backup link or an archived version.")}</p><div id="learnBox"><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:160px;margin-bottom:12px"></div><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:220px"></div></div>`;
  let data=null, done=[];
  try{ data=await api("/api/learn"); }catch(e){ $("learnBox").innerHTML=errHtml(e); return; }
  if(token){ try{ const pr=await api("/api/learn/progress"); done=pr.done||[]; }catch{} }
  const doneSet=new Set(done);
  const total=data.stages.reduce((a,st)=>a+st.items.length,0);
  const pct=total?Math.round(doneSet.size/total*100):0;
  const linkBadge=(it)=>{ const lk=data.links[it.id]; if(!lk) return ""; if(lk.via==="cadangan") return `<span class="muted">● ${L("tautan cadangan aktif","backup link active")}</span>`; if(lk.via==="arsip") return `<span class="muted">● ${L("tautan utama mati — versi arsip","main link dead — archived version")}</span>`; return lk.ok?`<span class="muted">● ${L("tautan aktif","link active")}</span>`:`<span class="muted">● ${L("tautan bermasalah","link problem")}</span>`; };
  const effUrl=(it)=>{ const lk=data.links[it.id]; return (lk&&lk.effective)||it.url; };
  $("learnBox").innerHTML=`
  <div class="card"><h3 style="margin-top:0">${L("Kemajuanmu","Your progress")}: ${doneSet.size}/${total} (${pct}%)</h3><div class="usagebar" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}" aria-label="${L("Kemajuan belajar","Learning progress")}"><div style="width:${pct}%"></div></div><p class="muted">${data.checkedAt?L("Tautan terakhir diperiksa otomatis: ","Links last auto-checked: ")+dts(data.checkedAt):L("Tautan belum diperiksa.","Links not checked yet.")} ${token?`<button class="ghost" id="learnRefresh" style="width:auto;padding:6px 14px">${L("Periksa tautan sekarang","Check links now")}</button>`:""}</p>${token?"":`<p class="muted">${L("Masuk untuk menyimpan kemajuan belajarmu.","Log in to save your learning progress.")} <a href="#/masuk">${L("Masuk","Log in")}</a></p>`}</div>
  ${data.stages.map(st=>{ const doneN=st.items.filter(it=>doneSet.has(it.id)).length; return `<div class="card"><h3 style="margin-top:0">${L(st.title,st.titleEn)}</h3><p class="muted">${L(st.desc,st.descEn)}</p><div class="progbar" role="img" aria-label="${doneN}/${st.items.length}"><i style="width:${st.items.length?Math.round(doneN/st.items.length*100):0}%"></i></div><p class="muted" style="margin-top:0">${doneN} ${L("dari","of")} ${st.items.length} ${L("materi selesai","items done")}</p>${st.items.map(it=>`<div class="learnrow"><input type="checkbox" id="ln-${it.id}" data-learn="${it.id}" ${doneSet.has(it.id)?"checked":""} ${token?"":"disabled"}><div><label for="ln-${it.id}"><b>${L(it.title,it.titleEn)}</b></label> ${it.free?`<span class="badge ok">${L("gratis","free")}</span>`:`<span class="badge warn">${L("berbayar","paid")}</span>`} ${linkBadge(it)}<br><label for="ln-${it.id}" class="muted">${L(it.desc,it.descEn)}</label><br><a class="actlink" href="${esc(safeUrl(effUrl(it)))}" target="_blank" rel="noopener noreferrer">${L("Buka situsnya","Open the site")} ↗</a></div></div>`).join("")}</div>`; }).join("")}
  <div class="card" style="border-left:4px solid var(--warn)"><h3 style="margin-top:0">${L("Aturan emas","Golden rule")}</h3><p class="muted">${L("Hanya uji situs yang memang disediakan untuk latihan, atau yang masuk ruang lingkup program resmi/izin tertulis. Mengakses sistem orang lain tanpa hak bisa berakibat pidana. Lihat halaman Program untuk lomba dan program resmi yang selalu diperbarui otomatis.","Only test sites provided for practice, or those within an official program scope/written permission. Accessing other people's systems without rights can be a criminal offense. See the Programs page for competitions and official programs that auto-update.")}</p><p><a href="#/program">${L("Lihat Info Lomba & Program","View Competitions & Programs")} →</a></p></div>`;
  document.querySelectorAll("[data-learn]").forEach(cb=>{ cb.onchange=async()=>{ try{ await api("/api/learn/progress",{method:"POST",body:{itemId:cb.dataset.learn,done:cb.checked}});
    const card=cb.closest(".card"); const boxes=[...card.querySelectorAll("[data-learn]")]; const doneN=boxes.filter(b=>b.checked).length;
    const pb=card.querySelector(".progbar"); if(pb){ pb.querySelector("i").style.width=(boxes.length?Math.round(doneN/boxes.length*100):0)+"%"; pb.setAttribute("aria-label",doneN+"/"+boxes.length); }
    const cap=card.querySelector("p.muted[style]"); if(cap) cap.textContent=doneN+" "+L("dari","of")+" "+boxes.length+" "+L("materi selesai","items done");
    const all=[...document.querySelectorAll("[data-learn]")]; const tot=all.filter(b=>b.checked).length; const totPct=all.length?Math.round(tot/all.length*100):0;
    const head=document.querySelector("#learnBox .card h3"); if(head) head.textContent=L("Kemajuanmu","Your progress")+": "+tot+"/"+all.length+" ("+totPct+"%)";
    const ub=document.querySelector("#learnBox .usagebar div"); if(ub) ub.style.width=totPct+"%";
    toast(L("Tersimpan — ","Saved — ")+tot+"/"+all.length+" ("+totPct+"%)");
  }catch(e){ cb.checked=!cb.checked; toast(e.message,true); } }; });
  const rb=$("learnRefresh"); if(rb) rb.onclick=async()=>{ const d=busy(rb,L("Memeriksa…","Checking…")); const y=window.scrollY; try{ await api("/api/learn/refresh",{method:"POST",body:{}}); await viewBelajar(); window.scrollTo(0,y); toast(L("Tautan selesai diperiksa.","Links checked.")); }catch(e){ d(); toast(e.message,true); } };
}

async function viewProgram(){
  app.innerHTML=`<h2>${t("programJudul")}</h2><div id="prog"><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:140px;margin-bottom:12px"></div><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:180px"></div></div>
  <div class="card"><h3 style="margin-top:0">${L("Situs tanpa program","Sites without a program")}</h3><p class="muted">${L("Kirim laporan ke kontak di berkas security.txt situs (alamat: namasitus/.well-known/security.txt) atau ke BSSN di","Send reports to the contact in the site's security.txt file (address: sitename/.well-known/security.txt) or to BSSN at")} <a href="mailto:bantuan70@bssn.go.id"><b>bantuan70@bssn.go.id</b></a>. ${L("Isi laporan: URL, jenis celah, langkah reproduksi, dampak. Jangan mengambil data lebih dari yang perlu, jangan mengubah atau menghapus apa pun, dan rahasiakan temuan sampai celahnya diperbaiki.","Report contents: URL, flaw type, reproduction steps, impact. Do not take more data than needed, do not change or delete anything, and keep findings confidential until fixed.")}</p></div>`;
  const render=(d)=>{
    $("prog").innerHTML=`<p class="muted">${d.updatedAt?L("Terakhir diperbarui otomatis: ","Last auto-updated: ")+dts(d.updatedAt):L("Pembaruan otomatis belum berjalan.","Automatic updates have not run yet.")}</p>`+
    d.groups.map(g=>`<h3>${esc(LANG==="en"?(g.groupEn||g.group):g.group)}</h3>`+g.items.map(p=>`<div class="card"><div class="t">${esc(p.name)}</div><div class="muted">${esc(LANG==="en"?(p.detailEn||p.detail):p.detail)}</div>${d.linkHealth&&d.linkHealth[p.url]===false?`<span class="badge bad">${L("tautan bermasalah — sedang diperiksa","link problem — being checked")}</span> `:""}<a class="actlink" href="${esc(safeUrl(p.url))}" target="_blank" rel="noopener" style="color:var(--ok)">${L("Info resmi","Official info")}</a></div>`).join("")).join("")+
    `<button class="ghost" id="refresh">${L("Perbarui info sekarang","Refresh info now")}</button>`;
    $("refresh").onclick=async()=>{ const b=$("refresh"); const d=busy(b,L("Memperbarui…","Refreshing…")); try{ render(await api("/api/programs/refresh",{method:"POST"})); toast(L("Info diperbarui.","Info refreshed.")); }catch(e){ d(); toast(e.message,true); } };
  };
  try{ render(await api("/api/programs")); }catch(e){ $("prog").innerHTML=errHtml(e); }
}
async function renderApiKey(){
  const box=$("apiKeyBox"); if(!box) return;
  try{ me=(await api("/api/auth/me")).user; }catch{ return; }
  if(me.hasApiKey){ box.innerHTML=`<p class="okmsg">${ic("check")} ${LANG==="en"?"API key active":"Kunci API aktif"} (••••${esc(me.apiKeyLast4||"")})</p><div class="btnrow"><button id="btnKeyNew" class="ghost">${t("buatKunci")}</button><button id="btnKeyDel" class="ghost" style="color:var(--bad);border-color:var(--bad)">${t("hapusKunci")}</button></div><div id="keyOut"></div>`; }
  else { box.innerHTML=`<button id="btnKeyNew">${t("buatKunci")}</button><div id="keyOut"></div>`; }
  const bn=$("btnKeyNew"); if(bn) bn.onclick=async()=>{ if(me.hasApiKey&&!(await confirmDialog(L("Kunci lama akan berhenti bekerja. Buat kunci baru?","The old key will stop working. Create a new key?")))) return; const d=busy(bn,L("Membuat…","Creating…")); try{ const r=await api("/api/auth/apikey",{method:"POST"}); $("keyOut").innerHTML=`<p class="muted">${LANG==="en"?"Save this key now, it will not be shown again:":"Simpan kunci ini sekarang, tidak ditampilkan lagi:"}</p><div class="btnrow"><input type="text" id="keyVal" readonly value="${esc(r.apiKey)}" aria-label="${t("kunciApi")}" style="flex:2"><button class="ghost" id="btnKeyCopy" style="flex:1">${t("salinKunci")}</button></div>`; $("btnKeyCopy").onclick=async()=>{ const ok=await copyText(r.apiKey,L("Kunci tersalin.","Key copied.")); if(ok){ $("btnKeyCopy").textContent=L("Tersalin ✓","Copied ✓"); setTimeout(()=>{ const b2=$("btnKeyCopy"); if(b2) b2.textContent=t("salinKunci"); },1800); } else { const kv=$("keyVal"); if(kv){ kv.focus(); kv.select(); } } }; scrollToEl($("keyOut")); }catch(e){ toast(e.message,true); } d(); };
  const bd=$("btnKeyDel"); if(bd) bd.onclick=async()=>{ if(await confirmDialog(LANG==="en"?"Delete API key?":"Hapus kunci API?")){ await api("/api/auth/apikey",{method:"DELETE"}); renderApiKey(); } };
}
async function renderOwner(){
  const box=$("ownerBox"); if(!box) return;
  try{ me=(await api("/api/auth/me")).user; }catch{ return; }
  if(!me.isOwner) return;
  try{ const d=await api("/api/admin/errors");
    box.innerHTML=`<div class="card"><h3 style="margin-top:0">${LANG==="en"?"Owner: recent errors":"Pemilik: kesalahan terakhir"}</h3>${d.errors.length?d.errors.slice(0,10).map(e=>`<div class="row"><div class="t">${esc(e.path)}</div><span class="muted">${dts(e.at)} · ${esc(e.message)}</span></div>`).join(""):`<p class="muted">${LANG==="en"?"No errors recorded.":"Tidak ada kesalahan tercatat."}</p>`}</div>`;
  }catch{}
}
async function renderTwoFA(){
  const box=$("twofaBox"); if(!box) return;
  try{ me=(await api("/api/auth/me")).user; }catch{ return; }
  if(me.twofa){ box.innerHTML=`<p class="okmsg" role="status">${L("2FA aktif.","2FA is active.")}</p><label for="tfaPw">${L("Kata sandi (untuk konfirmasi)","Password (to confirm)")}</label>${pwField("tfaPw")}<label for="tfaOff">${L("Kode 2FA untuk menonaktifkan","2FA code to disable")}</label><input type="text" id="tfaOff" inputmode="numeric" autocomplete="one-time-code" placeholder="${L("6 digit","6 digits")}"><button id="btnTfaOff" class="ghost">${L("Nonaktifkan 2FA","Disable 2FA")}</button>`; bindEyes();
    $("btnTfaOff").onclick=async()=>{ const _b=$("btnTfaOff"); _b.disabled=true; try{ await api("/api/auth/2fa/disable",{method:"POST",body:{code:$("tfaOff").value,password:$("tfaPw").value}}); toast(L("2FA dinonaktifkan. Perangkat lain dikeluarkan.","2FA disabled. Other devices signed out.")); renderTwoFA(); }catch(e){ _b.disabled=false; toast(e.message,true);} };
  } else { box.innerHTML=`<label for="tfaPw">${L("Kata sandi (untuk konfirmasi)","Password (to confirm)")}</label>${pwField("tfaPw")}<button id="btnTfaOn">${L("Aktifkan 2FA","Enable 2FA")}</button><div id="tfaSetup"></div>`; bindEyes();
    $("btnTfaOn").onclick=async()=>{ const _b=$("btnTfaOn"); const doneBusy=busy(_b,L("Menyiapkan…","Preparing…")); try{ const r=await api("/api/auth/2fa/setup",{method:"POST",body:{password:$("tfaPw").value}}); $("tfaSetup").innerHTML=`<p class="muted">${L("Tambahkan kunci rahasia ini ke aplikasi autentikator, lalu masukkan kode 6 digitnya (penyiapan berlaku 15 menit):","Add this secret key to your authenticator app, then enter its 6-digit code (setup valid for 15 minutes):")}</p><div class="btnrow"><input type="text" id="tfaSecret" readonly value="${esc(r.secret)}" aria-label="${L("Kunci rahasia 2FA","2FA secret key")}" style="flex:2"><button class="ghost" id="btnSecretCopy" style="flex:1">${L("Salin kunci","Copy key")}</button></div><label for="tfaCode">${L("Kode 6 digit","6-digit code")}</label><input type="text" id="tfaCode" inputmode="numeric" autocomplete="one-time-code"><button id="btnTfaVerify">${L("Verifikasi &amp; Aktifkan","Verify &amp; Enable")}</button>`;
      $("btnSecretCopy").onclick=async()=>{ const ok=await copyText(r.secret,L("Kunci tersalin.","Key copied.")); if(!ok){ const sv=$("tfaSecret"); if(sv){ sv.focus(); sv.select(); } } };
      scrollToEl($("tfaSetup")); $("tfaCode").focus();
      $("btnTfaVerify").onclick=async()=>{ const dv=busy($("btnTfaVerify"),L("Memverifikasi…","Verifying…")); try{ const d=await api("/api/auth/2fa/enable",{method:"POST",body:{code:$("tfaCode").value,password:$("tfaPw").value}}); if(d.recoveryCodes&&d.recoveryCodes.length){ box.innerHTML=`<p class="okmsg">${L("2FA aktif. Simpan kode pemulihan ini di tempat aman — tiap kode hanya bisa dipakai sekali dan tidak ditampilkan lagi:","2FA is active. Save these recovery codes somewhere safe — each works once and will not be shown again:")}</p><pre class="ev" id="recCodes">${d.recoveryCodes.map(esc).join("\n")}</pre><div class="btnrow"><button class="ghost" id="btnRecCopy">${L("Salin kode pemulihan","Copy recovery codes")}</button><button id="btnTfaDone">${L("Sudah kusimpan","I saved them")}</button></div>`; $("btnRecCopy").onclick=()=>copyText(d.recoveryCodes.join("\n"),L("Kode pemulihan tersalin.","Recovery codes copied.")); $("btnTfaDone").onclick=()=>renderTwoFA(); scrollToEl(box); } else renderTwoFA(); }catch(e){ dv(); toast(e.message,true);} };
    }catch(e){ doneBusy(); toast(e.message,true);} };
  }
}
function viewAkun(){
  if(needLogin())return;
  app.innerHTML=`<h2>${t("akunSaya")}</h2>
  <div class="card"><div class="t">${esc(me.name)}</div><div class="muted">${esc(me.email)} · ${L("Paket","Plan")} ${planL(me.plan)}${me.isOwner?` · <b style="color:var(--ok)">${L("Pemilik","Owner")}</b>`:""}</div><div style="height:8px"></div><button class="ghost" data-open-logout="1">${L("Keluar","Log out")}</button></div>
  <h3 class="sechead">${L("Profil","Profile")}</h3>
  <div class="card"><h3 style="margin-top:0">${L("Ubah nama","Change name")}</h3><label for="name">${L("Nama","Name")}</label><input type="text" id="name" autocomplete="name" value="${esc(me.name)}">${errBox("e1")}<button id="saveName">${L("Simpan nama","Save name")}</button></div>
  <div class="card"><h3 style="margin-top:0">Email</h3><p class="muted">${esc(me.email)} · ${me.emailVerified===false?`<b style="color:var(--warn)">${L("Belum terkonfirmasi","Not confirmed yet")}</b>`:`<b style="color:var(--ok)">${L("Terkonfirmasi","Confirmed")}</b>`}</p>${me.emailVerified===false?`<button id="resendV2">${L("Kirim tautan konfirmasi","Send confirmation link")}</button><p class="okmsg" id="okV2"></p>`:""}<label for="newEmail">${L("Email baru","New email")}</label><input type="email" id="newEmail" autocomplete="email" placeholder="${L("nama@email.com","name@email.com")}"><label>${L("Kata sandi (untuk konfirmasi)","Password (to confirm)")}</label>${pwField("pwEmail")}${errBox("e5")}<p class="okmsg" id="ok5"></p><button id="saveEmail" class="ghost">${L("Ganti email","Change email")}</button><p class="muted">${L("Tautan konfirmasi dikirim ke email baru; email lama diberi tahu.","A confirmation link is sent to the new email; the old email is notified.")}</p></div>
  <h3 class="sechead">${L("Keamanan","Security")}</h3>
  <div class="card"><h3 style="margin-top:0">${L("Ganti kata sandi","Change password")}</h3><label>${L("Kata sandi lama","Old password")}</label>${pwField("old")}<label>${L("Kata sandi baru","New password")}</label>${pwField("new",L("Minimal 8 karakter","At least 8 characters"),"new-password")}<div class="pwmeter" id="meter"></div><p class="pwlabel" id="meterL"></p>${errBox("e2")}<p class="okmsg" id="ok2"></p><button id="savePw">${L("Ganti kata sandi","Change password")}</button><p class="muted">${L("Perangkat lain akan dikeluarkan setelah kata sandi diganti.","Other devices will be signed out after the password change.")}</p></div>
  <div class="card"><h3 style="margin-top:0">${L("Webhook notifikasi (Pro)","Notification webhook (Pro)")}</h3>${me.plan==="pro"?`<p class="muted">${L("Alamat yang menerima pemberitahuan saat pemeriksaan terjadwal menemukan perubahan (skor turun/temuan baru).","An address that receives a notification when a scheduled scan finds changes (score drop/new findings).")}</p><label>URL Webhook</label><input type="text" id="whUrl" inputmode="url" autocomplete="url" placeholder="https://…" value="${esc(me.webhookUrl||"")}"><div class="btnrow"><button id="whSave">${L("Simpan webhook","Save webhook")}</button><button class="ghost" id="whTest">${L("Kirim uji","Send test")}</button></div><p class="okmsg" id="whOk"></p><p class="err" id="whErr"></p>`:`<p class="muted">${L("Fitur Pro: terima pemberitahuan perubahan skor ke Telegram/Discord/sistem kantormu lewat webhook.","Pro feature: receive score-change notifications to your Telegram/Discord/office system via webhook.")}</p><a class="btn ghost" href="#/harga">${L("Lihat Pro","See Pro")}</a>`}</div>
  <div class="card"><h3 style="margin-top:0">${L("Perangkat &amp; sesi","Devices &amp; sessions")}</h3><div id="sessBox"><div class="skel" role="status" aria-busy="true" aria-label="${L("Memuat","Loading")}" style="height:70px"></div></div><div style="height:8px"></div><button id="revokeOthers" class="ghost">${L("Keluarkan dari semua perangkat lain","Sign out all other devices")}</button><p class="okmsg" id="okSess"></p></div>
  <div class="card"><h3 style="margin-top:0">${L("Verifikasi dua langkah (2FA)","Two-factor verification (2FA)")}</h3><p class="muted">${L("Lapisan keamanan tambahan: setelah kata sandi, masukkan kode 6 digit dari aplikasi autentikator (mis. Google Authenticator).","An extra security layer: after your password, enter a 6-digit code from an authenticator app (e.g. Google Authenticator).")}</p><div id="twofaBox"></div></div>
  <div class="card"><h3 style="margin-top:0">${t("kunciApi")}</h3><p class="muted">${L("Pakai API untuk memeriksa situs dari sistemmu: POST /api/v1/scan dengan header X-API-Key.","Use the API to scan sites from your own system: POST /api/v1/scan with header X-API-Key.")}</p><div id="apiKeyBox"></div></div>
  <h3 class="sechead">${L("Preferensi","Preferences")}</h3>
  <div class="card"><h3 style="margin-top:0">${t("bahasa")}</h3><div class="themeopts" role="group" aria-label="${t("bahasa")}"><button type="button" class="ghost" data-langopt="id" aria-pressed="false">Bahasa Indonesia</button><button type="button" class="ghost" data-langopt="en" aria-pressed="false">English</button></div></div>
  <div class="card"><h3 style="margin-top:0">${t("tim")}</h3><p class="muted">${L("Berbagi pemeriksaan dengan tim dan atur peran anggota.","Share scans with your team and manage member roles.")}</p><a class="btn ghost" href="#/tim">${t("tim")}</a></div>
  <div id="ownerBox"></div>
  <div class="card"><h3 style="margin-top:0">${L("Tema tampilan","Appearance theme")}</h3><p class="muted">${L("Bawaan mengikuti tema perangkatmu. Pilihan tersimpan untuk kunjungan berikutnya.","Defaults to your device theme. Your choice is saved for future visits.")}</p><div class="themeopts" role="group" aria-label="${L("Tema tampilan","Appearance theme")}"><button type="button" class="ghost" data-themeopt="light" aria-pressed="false">${L("Terang","Light")}</button><button type="button" class="ghost" data-themeopt="dark" aria-pressed="false">${L("Gelap","Dark")}</button><button type="button" class="ghost" data-themeopt="system" aria-pressed="false">${L("Ikuti perangkat","Follow device")}</button></div></div>
  <h3 class="sechead">${L("Data & Paket","Data & Plan")}</h3>
  <div class="card"><h3 style="margin-top:0">${L("Data saya","My data")}</h3><p class="muted">${L("Unduh salinan data akun dan riwayat pemeriksaanmu (hak portabilitas data menurut UU PDP).","Download a copy of your account data and scan history (data portability right under UU PDP).")}</p><button id="btnExport" class="ghost">${L("Unduh Data Saya (JSON)","Download My Data (JSON)")}</button></div>
  <div class="card"><h3 style="margin-top:0">${L("Paket","Plan")}</h3><p class="muted">${L("Paketmu:","Your plan:")} <b>${planL(me.plan)}</b>. ${me.isOwner?L("Sebagai pemilik platform, paketmu Pro tanpa batas.","As the platform owner, your plan is unlimited Pro."):L("Paket Pro membuka pemeriksaan tanpa batas dan laporan PDF & Word.","Pro unlocks unlimited scans and PDF & Word reports.")}</p><a class="btn ghost" href="#/harga">${L("Lihat paket","View plans")}</a></div>
  <div class="card"><h3 style="margin-top:0">${L("Tentang aplikasi","About this app")}</h3><p class="muted">SIAP Aman · ${L("Versi","Version")} <span id="appVer">…</span><br>${L("Dikembangkan oleh","Developed by")} SIAP — Sistem Informasi Akbar Platform (Anugerah Akbar), 2026.<br><a class="actlink" href="#/tentang" style="color:var(--ok)">${L("Selengkapnya","Learn more")}</a></p></div>
  <button class="ghost" id="del" style="color:var(--bad);border-color:var(--bad)">${L("Hapus akun","Delete account")}</button>`;
  document.querySelectorAll("[data-themeopt]").forEach(b=>b.onclick=()=>setTheme(b.dataset.themeopt)); applyTheme();
  document.querySelectorAll("[data-langopt]").forEach(b=>{ b.classList.toggle("on",b.dataset.langopt===LANG); b.setAttribute("aria-pressed",b.dataset.langopt===LANG?"true":"false"); b.onclick=()=>setLang(b.dataset.langopt); });
  api("/api/config").then(c=>{ const v=$("appVer"); if(v) v.textContent=c.version||""; }).catch(()=>{});
  renderApiKey(); renderOwner();
  renderTwoFA();
  $("btnExport").onclick=async()=>{ const d0=busy($("btnExport"),L("Menyiapkan…","Preparing…")); try{ const d=await api("/api/auth/export"); download("siap-aman-data-saya.json",JSON.stringify(d,null,2),"application/json"); toast(L("Data kamu diunduh.","Your data was downloaded.")); }catch(e){ toast(e.message,true);} d0(); };
  $("saveName").onclick=async()=>{ const d0=busy($("saveName"),L("Menyimpan…","Saving…")); try{ const d=await api("/api/auth/profile",{method:"POST",body:{name:$("name").value}}); me=d.user; const idn=document.querySelector(".card .t"); if(idn) idn.textContent=me.name; toast(L("Nama tersimpan.","Name saved.")); }catch(e){ setErr("e1",e.message,"name"); } d0(); };
  bindEyes(); bindStrength("new","meter");
  const loadSess=async()=>{ try{ const d=await api("/api/auth/sessions"); $("sessBox").innerHTML=d.sessions.map(s=>`<div class="row"><div class="t">${esc(s.device)}${s.current?` <span class="st-lolos">(${L("perangkat ini","this device")})</span>`:""}<br><span class="muted">${L("Masuk","Signed in")} ${dts(s.createdAt)} · ${L("aktif","active")} ${dts(s.lastSeenAt)}</span></div>${s.current?"":`<button class="ghost" data-revoke="${s.id}">${L("Keluarkan","Sign out")}</button>`}</div>`).join("")||`<p class="muted">${L("Tidak ada sesi aktif.","No active sessions.")}</p>`; document.querySelectorAll("[data-revoke]").forEach(b=>b.onclick=async()=>{ const d0=busy(b); try{ await api("/api/auth/sessions/"+b.dataset.revoke,{method:"DELETE"}); toast(L("Perangkat dikeluarkan.","Device signed out.")); loadSess(); }catch(e){ d0(); toast(e.message,true); } }); }catch(e){ $("sessBox").innerHTML=errHtml(e); } };
  loadSess();
  const whs=$("whSave"); if(whs) whs.onclick=async()=>{ setErr("whErr",""); const d0=busy(whs,L("Menyimpan…","Saving…")); try{ await api("/api/auth/webhook",{method:"POST",body:{url:$("whUrl").value.trim()}}); me.webhookUrl=$("whUrl").value.trim(); $("whOk").textContent=L("Webhook tersimpan.","Webhook saved."); scrollToEl($("whOk")); }catch(e){ setErr("whErr",e.message,"whUrl"); } d0(); };
  const wht=$("whTest"); if(wht) wht.onclick=async()=>{ setErr("whErr",""); const d0=busy(wht,L("Mengirim uji…","Sending test…")); try{ await api("/api/auth/webhook/test",{method:"POST"}); $("whOk").textContent=L("Uji terkirim — periksa penerima webhook-mu.","Test sent — check your webhook receiver."); scrollToEl($("whOk")); }catch(e){ setErr("whErr",e.message); } d0(); };
  $("revokeOthers").onclick=async()=>{ const d0=busy($("revokeOthers"),L("Mengeluarkan…","Signing out…")); try{ await api("/api/auth/sessions/revoke-others",{method:"POST"}); $("okSess").textContent=L("Perangkat lain sudah dikeluarkan.","Other devices have been signed out."); loadSess(); }catch(e){ toast(e.message,true); } d0(); };
  const rv=$("resendV2"); if(rv) rv.onclick=async()=>{ const d0=busy(rv,L("Mengirim…","Sending…")); try{ await api("/api/auth/resend-verify",{method:"POST"}); $("okV2").textContent=L("Tautan konfirmasi sudah dikirim. Periksa emailmu.","Confirmation link sent. Check your email."); }catch(e){ toast(e.message,true);} d0(); };
  $("saveEmail").onclick=async()=>{ setErr("e5",""); const d0=busy($("saveEmail"),L("Mengirim…","Sending…")); try{ await api("/api/auth/change-email",{method:"POST",body:{newEmail:$("newEmail").value,password:$("pwEmail").value}}); $("ok5").textContent=L("Tautan konfirmasi dikirim ke email baru. Ketuk tautan itu untuk menyelesaikan.","Confirmation link sent to the new email. Tap it to finish."); scrollToEl($("ok5")); }catch(e){ setErr("e5",e.message,"newEmail"); } d0(); };
  $("savePw").onclick=async()=>{ setErr("e2",""); const d0=busy($("savePw"),L("Memeriksa kata sandi…","Checking password…")); try{ await assertPwOk($("new").value); $("savePw").textContent=L("Menyimpan…","Saving…"); await api("/api/auth/change-password",{method:"POST",body:{oldPassword:$("old").value,newPassword:$("new").value}}); $("ok2").textContent=L("Kata sandi berhasil diganti. Perangkat lain dikeluarkan.","Password changed. Other devices signed out."); scrollToEl($("ok2")); loadSess(); }catch(e){ setErr("e2",e.message,"old"); } d0(); };
  $("del").onclick=()=>{ const prevFocus=document.activeElement; const bg=document.createElement("div"); bg.className="modalbg"; const closeBg=()=>{ bg.remove(); if(prevFocus&&prevFocus.focus) prevFocus.focus(); }; bg.innerHTML=`<div class="delbox" role="dialog" aria-modal="true" aria-labelledby="delTitle"><h3 id="delTitle">${L("Hapus akun?","Delete account?")}</h3><p class="sub">${L("Akun dan semua datamu (riwayat pemeriksaan, jadwal, dan kunci API) akan dihapus permanen. Tindakan ini tidak bisa dibatalkan. Masukkan kata sandimu untuk memastikan.","Your account and all your data (scan history, schedules, and API key) will be permanently deleted. This cannot be undone. Enter your password to confirm.")}</p><label for="delPw">${L("Kata sandi","Password")}</label><input type="password" id="delPw" autocomplete="current-password">${me&&me.twofa?`<label for="delCode">${L("Kode 2FA","2FA code")}</label><input id="delCode" inputmode="numeric" autocomplete="one-time-code">`:""}<p class="err" id="delErr" role="alert"></p><div class="btnrow"><button class="ghost" id="delNo">${L("Batal","Cancel")}</button><button class="danger" id="delYes">${L("Ya, hapus akun","Yes, delete account")}</button></div></div>`; document.body.appendChild(bg); trapFocus(bg); bg.querySelector("#delPw").focus(); bg.querySelector("#delNo").onclick=()=>closeBg(); bg.addEventListener("click",e=>{ if(e.target===bg) closeBg(); }); bg.addEventListener("keydown",e=>{ if(e.key==="Escape") closeBg(); }); bg.querySelector("#delYes").onclick=async()=>{ try{ await api("/api/auth/delete-account",{method:"POST",body:{password:bg.querySelector("#delPw").value,code:bg.querySelector("#delCode")?bg.querySelector("#delCode").value.trim():""}}); bg.remove(); token=""; localStorage.removeItem("siap_token"); me=null; location.hash="#/"; }catch(e){ bg.querySelector("#delErr").textContent=e.message; } }; };
}
function bindLabels(){ document.querySelectorAll(".okmsg").forEach(o=>o.setAttribute("role","status")); document.querySelectorAll("label:not([for])").forEach((lb,i)=>{ if(lb.querySelector("input,select,textarea")) return; let el=lb.nextElementSibling; while(el&&!(el.matches&&el.matches("input,select,textarea"))){ const inner=el.querySelector?el.querySelector("input,select,textarea"):null; if(inner){ el=inner; break; } el=el.nextElementSibling; } if(el){ if(!el.id) el.id="fld"+i+"_"+Math.random().toString(36).slice(2,6); lb.setAttribute("for",el.id); } });
  document.querySelectorAll(".err").forEach((er,i)=>{ if(!er.id) er.id="err"+i+"_"+Math.random().toString(36).slice(2,6); er.setAttribute("role","alert"); const card=er.closest(".card")||document; card.querySelectorAll("input,select,textarea").forEach(inp=>{ const cur=(inp.getAttribute("aria-describedby")||"").split(" ").filter(Boolean); if(!cur.includes(er.id)){ cur.push(er.id); inp.setAttribute("aria-describedby",cur.join(" ")); } }); }); }
document.documentElement.lang=LANG;
async function route(){
  clearInterval(pollTimer);
  window.scrollTo(0,0);
  setTimeout(bindLabels,0);
  if(token&&!me){ try{ me=(await api("/api/auth/me")).user; }catch{ token=""; localStorage.removeItem("siap_token"); } }
  renderNav();
  const _dispatch=()=>{
  const pm=location.pathname.match(/^\/r\/([a-z0-9]+)$/);
  if(pm&&!location.hash) return viewPublic(pm[1]);
  const raw=location.hash.replace("#","")||"/";
  const path=raw.split("?")[0];
  const rm=path.match(/^\/r\/([a-z0-9]+)$/);
  if(rm) return viewPublic(rm[1]);
  if(path==="/") return me?viewDasbor():viewLanding();
  if(path==="/contoh") return viewContoh();
  if(path==="/harga") return viewHarga();
  if(path==="/syarat") return viewLegal("syarat");
  if(path==="/privasi") return viewLegal("privasi");
  if(path==="/kontak") return viewLegal("kontak");
  if(path==="/tentang") return viewTentang();
  if(path==="/bantuan") return viewBantuan();
  if(path==="/masuk") return viewMasuk();
  if(path==="/daftar") return viewDaftar();
  if(path==="/lupa") return viewLupa();
  if(path==="/reset") return viewReset();
  if(path==="/periksa-email") return viewPeriksaEmail();
  if(path==="/verifikasi") return viewVerifikasi();
  if(path==="/dasbor") return viewDasbor();
  if(path==="/periksa") return viewPeriksa();
  if(path==="/melacak") return viewMelacak();
  if(path==="/hasil") return viewHasil();
  if(path==="/riwayat") return viewRiwayat();
  if(path==="/program") return viewProgram();
  if(path==="/belajar") return viewBelajar();
  if(path==="/kisah") return viewKisah();
  if(path==="/akun") return viewAkun();
  if(path==="/jadwal") return viewJadwal();
  if(path==="/tim") return viewTim();
  if(path==="/status") return viewStatus();
  app.innerHTML=`<div class="card" style="text-align:center"><h2>${L("Halaman tidak ditemukan","Page not found")}</h2><p class="muted">${L("Alamat yang kamu buka tidak ada di SIAP Aman.","The address you opened does not exist in SIAP Aman.")}</p><a class="btn" href="#/">${L("Ke Beranda","Go Home")}</a></div>`;
  };
  const _p=_dispatch();
  Promise.resolve(_p).catch(()=>{}).then(()=>{ if(!document.querySelector(".modalbg")) focusHeading(); });
}

// ---------- Tema (mengikuti perangkat, ikon kecil, pilihan di Akun) ----------
const SUN='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>';
const MOON='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.8A9 9 0 1 1 11.2 3 7 7 0 0 0 21 12.8z"/></svg>';
function themePref(){ return localStorage.getItem("siap_theme")||"system"; }
function applyTheme(){
  const pref=themePref();
  const dark = pref==="dark" || (pref==="system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.theme = dark?"dark":"light";
  document.documentElement.dataset.themePref=pref;
  const logo=$("brandLogo"); if(logo) logo.src = dark?"/logo-wordmark-putih.webp":"/logo-wordmark.webp";
  const al=$("aboutLogo"); if(al) al.src = dark?"/logo-wordmark-putih.webp":"/logo-wordmark.webp";
  const btn=$("themeBtn"); if(btn) btn.innerHTML = dark?SUN:MOON;
  const meta=document.querySelector('meta[name="theme-color"]'); if(meta) meta.setAttribute("content", dark?"#121614":"#f7f9f8");
  document.querySelectorAll("[data-themeopt]").forEach(b=>{ b.classList.toggle("on", b.dataset.themeopt===pref); b.setAttribute("aria-pressed", b.dataset.themeopt===pref?"true":"false"); });
  if(window.turnstile&&$("tsBox")) initTurnstile();
  if(window._renderGoogleBtn&&$("gBtn")) window._renderGoogleBtn();
}
function setTheme(pref){ localStorage.setItem("siap_theme",pref); applyTheme(); }
$("themeBtn").onclick=()=>{ const dark=document.documentElement.dataset.theme==="dark"; setTheme(dark?"light":"dark"); };
window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change",()=>{ if(themePref()==="system") applyTheme(); });
let _rszT=null; window.addEventListener("resize",()=>{ clearTimeout(_rszT); _rszT=setTimeout(()=>{ if(window._renderGoogleBtn&&$("gBtn")) window._renderGoogleBtn(); },300); });
applyTheme();
try{ new MutationObserver(()=>bindLabels()).observe(document.getElementById("app"),{childList:true,subtree:true}); }catch(e){}
window.addEventListener("hashchange",route);
registerSW();
route();
