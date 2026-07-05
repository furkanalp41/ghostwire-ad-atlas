/* Section 14 — Box-by-Box Teknik İndeksi (tables-only; HTB / PG / VulnLab metodoloji haritası) */
window.GW.push({
  id: "boxes",
  num: 14,
  navTitle: "Box-by-Box İndeksi",
  title: "Box-by-Box Teknik İndeksi",
  stage: "",
  intro:
    "<p>Bu bölüm bir <strong>çapraz-referans indeksidir</strong>: hangi kutu hangi AD tekniğini öğretir? " +
    "Diğer bölümlerdeki her teknik <b>“🗂 Görüldüğü Kutular”</b> alanında kutu adı verir — burada tersini " +
    "yaparız: kutuyu ver, tekniği + gideceğin bölümü al. Sınav öncesi tekrar için ya da bir teknikte " +
    "takıldığında “bunu hangi retired box'ta pratik edebilirim?” diye bakmak için kullan.</p>" +
    "<p>Hücrelerdeki <b>[[bölüm]]</b> linkleri seni ilgili metodoloji sayfasına götürür: " +
    "[[preauth]] (AS-REP/spray), [[kerberos]] (Kerberoast), [[delegation]] (RBCD/S4U/gMSA), " +
    "[[acl]] (WriteDACL/GenericAll), [[adcs]] (ESC1-16), [[dumping]] (DCSync/ntds), " +
    "[[domainpriv]] (DnsAdmins/GPO/trust), [[mssql]], [[privesc]] (host token/potato).</p>",
  callouts: [
    { kind: "tip", text: "**Kullanım:** Bir teknikte zayıfsan (ör. RBCD) tablolarda o bölüm linkini ara — ör. `Support`, `Resourced`, `Rebound` sana RBCD öğretir. Bir kutu grubunu bitirince o satırdaki tüm tekniklerin **kas hafızasına** girmiş olmalı." },
    { kind: "warn", text: "**Spoiler değil, metodoloji:** Buradaki özetler yol-haritası düzeyindedir (writeup'ın birebir kopyası değil). Sürümler/patch'ler değişebilir; asıl kaynak her zaman [[method]] akışıdır — enum → sinyal → teknik. Kutuyu kendin çöz, sadece takıldığında bu tabloyu **hangi bölüme bakayım** pusulası olarak kullan." }
  ],
  tables: [
    {
      title: "Tablo 1 — HTB (Active Directory / Windows)",
      headers: ["Kutu", "Platform", "Foothold", "Ana AD Teknikleri", "PrivEsc", "Öğrettiği Ders"],
      rows: [
        ["Active", "Windows AD", "SYSVOL'de `Groups.xml` GPP `cpassword` → AES ile decrypt (`gpp-decrypt`) → svc account", "GPP parola avı · SPN [[kerberos]] Kerberoast", "Administrator SPN'ini Kerberoast → hashcat **13100** → DA [[kerberos]]", "GPP cpassword + Kerberoast — klasik ilk AD kutusu"],
        ["Mentor", "Windows AD", "SNMP community brute (`snmpwalk`/`onesixtyone`) → config'te API cred → app RCE", "Parola tekrarı · [[dumping]] DCSync", "Replication hakkı olan user → `secretsdump -just-dc` DCSync [[dumping]]", "SNMP enum'dan DCSync'e giden zincir"],
        ["Servmon", "Windows", "NVMS-1000 directory traversal (LFI) → `Passwords.txt` oku → NSClient++ web parolası", "— (host-local, minimal AD)", "NSClient++ ExternalScripts ile SYSTEM komut çalıştır [[privesc]]", "LFI ile cred okuma + NSClient++ privesc"],
        ["Support", "Windows AD", "SMB `support-tools` share → `UserInfo.exe` reverse → LDAP parolası decrypt → LDAP `info` alanı", "[[enum]] LDAP recon · [[delegation]] RBCD", "GenericAll → DC'ye msDS-AllowedToActOnBehalf yaz → RBCD + S4U [[delegation]]", "LDAP recon + Resource-Based Constrained Delegation"],
        ["Sauna", "Windows AD", "Web ekibi isimlerinden username üret → AS-REP roast (`GetNPUsers`) → hashcat **18200**", "[[preauth]] AS-REP roast · autologon cred", "Registry autologon parolası → svc_loanmgr GetChanges → DCSync [[dumping]]", "AS-REP + autologon + DCSync üçlüsü"],
        ["Forest", "Windows AD", "Null-session RID brute → svc-alfresco AS-REP roast (`GetNPUsers`) [[preauth]]", "[[acl]] WriteDACL · Account Operators", "Exchange grubu → domain'e WriteDACL → kendine DCSync ver [[acl]] → [[dumping]]", "BloodHound ACL yolu: WriteDACL → DCSync"],
        ["Blackfield", "Windows AD", "Anon SMB `profiles$` → RID/user listesi → AS-REP roast → svc [[preauth]]", "[[dumping]] LSASS/ntds · SeBackupPrivilege", "`forensic` share'de LSASS dump → mimikatz; sonra SeBackupPrivilege ile `ntds.dit` [[privesc]]", "AS-REP + SeBackupPrivilege ile ntds çıkarma"],
        ["Timelapse", "Windows AD", "SMB'de şifreli `.zip`/`.pfx` → `zip2john`+`pfx2john` crack → sertifika ile WinRM", "[[enum]] cert auth · [[acl]] LAPS-read", "LAPS Readers grubu → `ms-Mcs-AdmPwd` oku → local admin [[domainpriv]]", "PFX sertifika ile auth + LAPS parola okuma"],
        ["Return", "Windows AD", "Yazıcı web paneli LDAP server'ı kendine çevir → `nc` ile plaintext LDAP cred yakala", "[[enum]] cred passback", "Server Operators grubu → servis binPath değiştir → SYSTEM [[privesc]]", "Printer LDAP pass-back + Server Operators servis abuse"],
        ["Intelligence", "Windows AD", "Web'de tarih-şablonlu PDF'ler → metadata'dan default parola → password spray [[preauth]]", "[[delegation]] gMSA · constrained delegation (S4U)", "ReadGMSAPassword → gMSA → DC'ye constrained deleg S4U → DA [[delegation]]", "gMSA okuma + constrained delegation zinciri"],
        ["Monteverde", "Windows AD", "AD user enum → password spray (kullanıcı adı = parola) [[preauth]]", "Azure AD Connect · [[domainpriv]]", "Azure AD Connect SQL DB'sinden decrypt → DA plaintext parola [[domainpriv]]", "Spray + Azure AD Connect'ten DA cred sızdırma"],
        ["Cascade", "Windows AD", "LDAP enum → `cascadeLegacyPwd` base64 + VNC registry parolası decrypt", "[[enum]] LDAP · AD Recycle Bin", "Silinmiş AD objesinden (`Get-ADObject -IncludeDeletedObjects`) plaintext parola → DA grubu [[domainpriv]]", "LDAP recon + AD Recycle Bin'de gömülü parola"],
        ["Cerberus", "Windows AD", "Reverse-proxy arkasındaki Icinga2 web → auth bypass/RCE → host shell", "Firefox/DPAPI cred · [[delegation]] shadow credentials", "Kayıtlı cred → BloodHound yolu → shadow credentials (`msDS-KeyCredentialLink`) → PKINIT [[delegation]]", "İç servis pivot + shadow credentials ile AD ele geçirme"],
        ["Multimaster", "Windows AD", "WAF-bypass SQLi ile kullanıcı hash dump → crack → BloodHound [[enum]]", "[[acl]] GenericWrite · [[dumping]]", "ACL yolu (GenericWrite) → hedef user → DCSync hakkı [[acl]] → [[dumping]]", "WAF-bypass SQLi + zincirli ACL abuse"],
        ["Escape", "Windows AD", "MSSQL guest login → `xp_dirtree \\\\attacker\\` ile NetNTLMv2 yakala (**5600**) → sql_svc", "[[mssql]] UNC coerce · [[adcs]] ESC1", "Log'da admin cred → ADCS **ESC1** vulnerable template → DA sertifikası [[adcs]]", "MSSQL UNC hash capture + ADCS ESC1"],
        ["Authority", "Windows AD", "SMB'de Ansible vault → `ansible2john` crack → PWM config → LDAP cred", "[[enum]] PWM/LDAP · [[adcs]] ESC1", "ADCS **ESC1** (enrollee supplies subject) → DA UPN ile sertifika → `certipy` [[adcs]]", "Ansible vault crack + PWM + ADCS ESC1"],
        ["Certified", "Windows AD", "Assumed-breach cred → BloodHound ACL analizi [[enum]]", "[[acl]] WriteOwner · [[delegation]] shadow cred · [[adcs]] ESC9", "WriteOwner → GenericAll → shadow credentials → ADCS **ESC9** (no security ext) → DA [[adcs]]", "ACL → shadow cred → ADCS ESC9 tam zinciri"],
        ["TheFrizz", "Windows AD", "Gibbon-LMS RCE/SQLi (CVE) → MySQL/Keepass cred → Kerberos-only auth (`getTGT`)", "[[kerberos]] TGT · [[domainpriv]] GPO abuse", "Yazılabilir GPO → `pyGPOAbuse`/`SharpGPOAbuse` ile immediate task → DA [[domainpriv]]", "Web LMS RCE + writable GPO ile domain ele geçirme"],
        ["Rebound", "Windows AD", "Anon RID brute → toplu AS-REP roast + password spray [[preauth]]", "[[kerberos]] Kerberoast · [[delegation]] RBCD + S4U2self · [[acl]]", "gMSA → RBCD + protocol-transition S4U2self + shadow cred zinciri → DA [[delegation]]", "İnsane Kerberos: S4U2self, RBCD, krbrelayx zinciri"],
        ["Fluffy", "Windows AD", "`.library-ms`/`.lnk` phishing (CVE-2025) veya assumed cred → SMB → shadow creds", "[[delegation]] shadow credentials · [[adcs]] ESC16", "ACL → shadow credentials → ADCS **ESC16** (Security Ext disabled) → DA [[adcs]]", "Shadow credentials + ADCS ESC16"],
        ["Tombwatcher", "Windows AD", "Assumed cred → BloodHound → AddSelf/WriteOwner grup zinciri [[acl]]", "[[acl]] WriteOwner · AD Recycle Bin · [[adcs]] ESC (15/14)", "Silinmiş user'ı Recycle Bin'den restore → gMSA/GenericAll → ADCS ESC → DA [[adcs]]", "ACL zinciri + AD Recycle Bin restore + ADCS"],
        ["Vintage", "Windows AD", "Assumed cred, **NTLM kapalı** (Kerberos-only) → pre-Win2000 computer account takeover", "[[preauth]] pre2k · [[delegation]] gMSA/RBCD · [[acl]]", "gMSA read → ACL (AddSelf/GenericAll) → grup → DCSync [[dumping]]", "Kerberos-only ortam, pre2k hesaplar, gMSA/RBCD zinciri"],
        ["EscapeTwo", "Windows AD", "Assumed cred → xlsx içindeki cred → MSSQL `xp_cmdshell` [[mssql]]", "[[mssql]] · [[adcs]] ESC4 → ESC1", "ADCS **ESC4** (template üzerinde yazma hakkı) → ESC1'e çevir → DA sertifikası [[adcs]]", "MSSQL + ADCS ESC4 template hijack → ESC1"],
        ["Manager", "Windows AD", "RID brute → zayıf parola (user=parola) → MSSQL → web.config yedeği [[mssql]]", "[[enum]] RID brute · [[adcs]] ESC7", "ADCS **ESC7** (Manage CA/Manage Certificates) → kendi request'ini onayla → DA [[adcs]]", "RID brute + MSSQL + ADCS ESC7 (CA yönetim hakkı)"],
        ["Flight", "Windows AD", "Web `?view=` LFI/RFI → Responder ile NetNTLMv2 yakala (**5600**) → spray", "[[preauth]] spray · [[enum]] · NTLM capture", "Yazılabilir IIS share'e webshell → svc → potato/`printspoofer` → SYSTEM [[privesc]]", "NTLM capture + password reuse + writable web root"],
        ["Cicada", "Windows AD", "Anon SMB → default parola paylaşım notu → RID/user enum [[enum]]", "[[enum]] anon SMB · [[dumping]]", "SeBackupPrivilege → SAM/SYSTEM hive veya `ntds.dit` dump → admin [[privesc]]", "SMB enum + SeBackupPrivilege → hive/ntds"],
        ["Administrator", "Windows AD", "Assumed-breach cred → BloodHound ACL grafiği [[enum]]", "[[acl]] ForceChangePassword/GenericAll · [[kerberos]] · [[dumping]]", "ForceChangePassword zinciri → targeted Kerberoast (**13100**) → DCSync [[dumping]]", "Saf ACL zinciri: ForceChangePassword → Kerberoast → DCSync"],
        ["Resolute", "Windows AD", "LDAP `description` alanında default parola → password spray [[preauth]]", "[[enum]] LDAP desc · [[domainpriv]] DnsAdmins", "DnsAdmins grubu → `dns.exe` servisine kötücül DLL yükle → restart → SYSTEM [[domainpriv]]", "AD description'da parola + DnsAdmins DLL injection"],
        ["Jeeves", "Windows", "Jenkins (auth'suz `/script` console) → Groovy RCE → host shell", "— (workgroup, minimal AD)", "KeePass `.kdbx` crack (`keepass2john`) → NTLM hash → Pass-the-Hash admin [[dumping]]", "Jenkins Groovy RCE + KeePass crack + PtH"],
        ["Heist", "Windows", "Cisco config Type-7/Type-5 parola crack → user listesi → spray", "[[enum]] · [[dumping]] process memory", "Firefox process'i `procdump` ile dump → memory'de admin parola → WinRM [[dumping]]", "Cisco parola crack + process-memory cred hasadı"],
        ["Access", "Windows", "Anon FTP → `.mdb`/`.pst` → Access DB + Outlook arşivinden cred", "— (standalone)", "`runas`/`cmdkey` ile saklı admin cred → DPAPI → yönetici shell [[dumping]]", "Access DB + PST + Windows saklı kimlik bilgileri"],
        ["Aero", "Windows", "Windows Themes `.theme` dosyası ThemeBleed (CVE-2023-38146) → RCE", "— (client-side exploit)", "Kernel/servis CVE ile local privesc → SYSTEM [[privesc]]", "ThemeBleed tema dosyası ile client-side RCE"],
        ["Mailing", "Windows", "hMailServer + Outlook MonikerLink (CVE-2024-21413) → NetNTLM leak → crack (**5600**)", "[[preauth]] NTLM leak", "Yüklü uygulama (LibreOffice makro / servis) ile privesc → admin [[privesc]]", "Outlook MonikerLink NTLM sızıntısı"],
        ["Builder", "Linux", "Jenkins arbitrary file read (CVE-2024-23897) → `credentials.xml`+master.key decrypt", "— (Linux CI)", "Decrypt edilen Jenkins cred/SSH key → root [[privesc]]", "Jenkins CVE-2024-23897 file-read + cred decrypt"]
      ]
    },
    {
      title: "Tablo 2 — PG Practice (Active Directory / Windows)",
      headers: ["Kutu", "Platform", "Foothold", "Ana AD Teknikleri", "PrivEsc", "Öğrettiği Ders"],
      rows: [
        ["Access", "Windows AD", "Web/servis foothold → config'te veya share'de plaintext cred [[enum]]", "[[enum]] cred hunt", "SeImpersonate → `PrintSpoofer`/`GodPotato` → SYSTEM [[privesc]]", "Servisten cred + SeImpersonate potato"],
        ["Heist", "Windows", "Web CMS (SweetRice) admin → PHP webshell yükle → svc", "— (standalone)", "SeImpersonate → JuicyPotato/`PrintSpoofer` → SYSTEM [[privesc]]", "CMS admin + SeImpersonate token abuse"],
        ["Resourced", "Windows AD", "Null-session SMB/RID enum → user → BloodHound [[enum]]", "[[delegation]] RBCD · [[dumping]]", "GenericAll → fake computer ekle → RBCD + S4U → DA; GetChangesAll → DCSync [[dumping]]", "Resource-Based Constrained Delegation (RBCD) tam örneği"],
        ["Nagoya", "Windows AD", "Web isimlerinden username üret → user enum → spray/zayıf parola [[preauth]]", "[[acl]] GenericWrite · [[kerberos]] targeted Kerberoast", "GenericWrite → hedefe SPN yaz → targeted Kerberoast (**13100**) veya shadow cred [[kerberos]]", "User enum + targeted Kerberoast / shadow credential"],
        ["Hutch", "Windows AD", "LDAP anonymous bind → `description`/`info` alanında parola [[enum]]", "[[enum]] LDAP anon", "WebDAV `PUT` ile webshell (IIS) → SeImpersonate → `PrintSpoofer` [[privesc]]", "Anonim LDAP bilgi sızıntısı + WebDAV upload + potato"],
        ["Vault", "Windows AD", "Web/servis foothold → cred → domain user [[enum]]", "[[enum]] · [[dumping]]", "SeImpersonate veya saklı cred → local admin → hash dump [[dumping]]", "Servis cred + token/hash privesc"],
        ["Hokkaido", "Windows AD", "Anon SMB share → paylaşımda cred → domain user [[enum]]", "[[acl]] gMSA/LAPS read", "ReadGMSAPassword veya LAPS `ms-Mcs-AdmPwd` oku → local admin [[domainpriv]]", "SMB enum + gMSA/LAPS parola okuma"],
        ["Symbolic", "Windows AD", "Web/servis foothold → domain cred [[enum]]", "[[enum]] · [[acl]]", "ACL/BloodHound yolu → grup üyeliği → DCSync veya potato [[dumping]]", "BloodHound ACL yolu ile eskalasyon"],
        ["Nara", "Windows AD", "Servis/web foothold → paylaşım/veritabanı cred [[enum]]", "[[preauth]] spray · [[acl]]", "Password reuse/spray → ACL → grup → DA [[acl]]", "Parola tekrarı + ACL zinciri"],
        ["Kyoto", "Windows AD", "Web/servis + RID enum → AS-REP/spray [[preauth]]", "[[preauth]] AS-REP · [[kerberos]]", "AS-REP roast (**18200**)/Kerberoast (**13100**) → crack → user → DA [[kerberos]]", "Kerberos roasting temel akışı"],
        ["Squid", "Windows", "Açık **Squid proxy** (3128) → `spose`/proxychains ile iç portları tara", "[[pivoting]] proxy pivot", "Proxy arkasındaki iç servise ulaş → cred → RCE → SYSTEM [[privesc]]", "Squid proxy ile iç ağa pivot"],
        ["Algernon", "Windows", "**SmarterMail** RCE (CVE-2019-7214, .NET deserialization) → SYSTEM", "— (single exploit)", "SmarterMail servisi zaten SYSTEM → doğrudan yönetici [[privesc]]", "SmarterMail deserialization tek-adım RCE"],
        ["Authby", "Windows", "Anon FTP → basic-auth panel cred → dosya upload → webshell", "— (standalone)", "Yazılabilir servis/scheduled task binary hijack → SYSTEM [[privesc]]", "FTP + basic-auth + writable servis privesc"],
        ["Craft", "Windows", "Web app foothold (upload/RCE) → svc account", "— (standalone)", "SeImpersonate veya writable binary → SYSTEM [[privesc]]", "Web upload + servis/token privesc"],
        ["Jacko", "Windows", "**H2 Database** console → JNI/alias ile RCE → host shell", "— (standalone)", "Writable app dizini / PaperStream ile binary hijack → SYSTEM [[privesc]]", "H2 DB console RCE + writable app privesc"],
        ["Kevin", "Windows", "**HP Power Manager** buffer overflow (CVE-2009-2685) → SYSTEM", "— (BOF exploit)", "Exploit doğrudan SYSTEM shell verir [[privesc]]", "Klasik servis BOF exploit (OSCP-benzeri)"],
        ["Shenzi", "Windows", "Açık SMB share → WordPress config cred → PHP reverse shell", "[[enum]] SMB", "SeImpersonate → JuicyPotato/`PrintSpoofer` → SYSTEM [[privesc]]", "Açık SMB + WordPress + potato"],
        ["Slort", "Windows", "Web dosya upload → webshell → svc account", "— (standalone)", "Unquoted service path / zamanlanmış binary hijack → SYSTEM [[privesc]]", "Unquoted service path & scheduled-task binary planting"],
        ["MedJed", "Windows", "**BoltWire** CMS LFI → cred → SMB → svc", "[[enum]]", "Servis privesc (writable path / usoclient DLL) → SYSTEM [[privesc]]", "CMS LFI + servis yol privesc"],
        ["Nickel", "Windows", "Web API command injection → FTP/SSH cred → host", "[[enum]]", "Config/binary'de saklı admin cred → yönetici [[dumping]]", "API komut enjeksiyonu + saklı cred"],
        ["Hepet", "Windows", "Web/servis foothold → cred → svc", "[[enum]]", "SeImpersonate veya writable servis → SYSTEM [[privesc]]", "Web cred + token/servis privesc"],
        ["DVR4", "Windows", "**Argus Surveillance DVR** directory traversal (CVE-2018-11517) → parola oku", "— (standalone)", "Zayıf servis (ScreenSaver/writable path) → SYSTEM [[privesc]]", "Argus DVR path traversal + servis privesc"],
        ["Validator", "Windows", "Web (manuel SQLi / param) → cred → host", "— (standalone)", "**SeRestore** privilege → sistem dosyasını (utilman/sethc) overwrite → SYSTEM [[privesc]]", "SeRestore privilege abuse"],
        ["Marshalled", "Windows", "ASP.NET **ViewState** deserialization (leaked `machineKey`) → RCE", "— (standalone)", "SeImpersonate → potato → SYSTEM [[privesc]]", "ViewState machineKey deserialization + potato"],
        ["Educated", "Linux", "Web app RCE/injection → svc", "— (Linux)", "SUID/sudo/cron misconfig → root [[privesc]]", "Web RCE + Linux privesc temelleri"],
        ["Payday", "Linux", "**CS-Cart** admin → PHP shell → düşük yetki", "— (Linux)", "Parola tekrarı (web cred = root parolası) → `su root` [[privesc]]", "Parola tekrarı ile root'a atlama"],
        ["Snookums", "Windows", "**SimplePHPQuiz**/web → cred → SMB → svc", "[[enum]]", "MySQL UDF veya SeImpersonate → SYSTEM [[privesc]]", "Web cred + MySQL UDF / token privesc"]
      ]
    },
    {
      title: "Tablo 3 — VulnLab (AD + zincir)",
      headers: ["Kutu", "Platform", "Foothold", "Ana AD Teknikleri", "PrivEsc", "Öğrettiği Ders"],
      rows: [
        ["Baby", "Windows AD", "LDAP anonymous read → `info`/`description` alanında parola → süresi dolmuş (`kpasswd` reset)", "[[enum]] LDAP anon · [[preauth]] password-change", "Server/Backup Operators grubu → SeBackup ile ntds veya servis abuse → DA [[privesc]]", "Anonim LDAP + must-change-password + operator grubu"],
        ["Baby2", "Windows AD", "Assumed cred → BloodHound → ACL yolu [[enum]]", "[[acl]] GenericAll/GenericWrite · [[dumping]]", "ACL → grup üyeliği → DCSync (`secretsdump -just-dc`) [[dumping]]", "Temiz ACL → DCSync yolu"],
        ["Breach", "Windows AD", "Servis coerce + **NTLM relay** (`ntlmrelayx`) veya MSSQL foothold", "[[preauth]] relay · [[mssql]] · [[delegation]]", "Relay → LDAP/RBCD ya da SQL linked-server → DA [[delegation]]", "Coerce + NTLM relay tabanlı ele geçirme"],
        ["Sweep", "Windows AD", "Servis/host cred → domain user [[enum]]", "[[preauth]] spray · [[acl]]", "Spray → ACL/BloodHound yolu → grup → DA [[acl]]", "Spray + ACL yayılımı (lateral sweep)"],
        ["Sendai", "Windows AD", "Assumed-breach cred → BloodHound → Kerberoast [[kerberos]]", "[[kerberos]] Kerberoast · [[adcs]] ESC1", "Kerberoast (**13100**) → svc → ADCS **ESC1** → DA sertifikası [[adcs]]", "Kerberoast + ADCS ESC1 kombinasyonu"],
        ["Job", "Windows AD", "Web (iş başvuru portalı) upload/RCE → host [[enum]]", "[[preauth]] NTLM capture · [[acl]]", "Yakalanan NetNTLM/cred → ACL yolu → DA [[acl]]", "Web upload + NTLM capture + AD yayılımı"],
        ["Job2", "Windows AD", "Web foothold → domain cred [[enum]]", "[[kerberos]] · [[delegation]]", "Kerberoast/delegation zinciri → DA [[delegation]]", "İkinci seviye Kerberos/delegation pratiği"],
        ["Lock", "Windows AD", "Gitea/servis token → repo/config cred → host [[enum]]", "[[enum]] cred hunt · [[dumping]]", "Saklı cred/DPAPI → local admin → hash dump → DA [[dumping]]", "DevOps servis token + DPAPI cred hasadı"],
        ["Escape", "Windows AD", "MSSQL/servis foothold → svc account [[mssql]]", "[[adcs]] ESC · [[delegation]]", "ADCS ESC veya delegation zinciri → DA [[adcs]]", "MSSQL + sertifika/delegation eskalasyonu"],
        ["Bruno", "Windows AD", "Web/servis foothold → domain cred [[enum]]", "[[acl]] · [[adcs]]", "ACL → ADCS ESC template → DA sertifikası [[adcs]]", "ACL + ADCS sertifika zinciri"],
        ["Delegate", "Windows AD", "Assumed cred → BloodHound delegation analizi [[enum]]", "[[delegation]] unconstrained/constrained/RBCD", "Delegation abuse (`Rubeus s4u`/`getST`) + coerce → DA TGT [[delegation]]", "Kerberos delegation'ın üç türünün laboratuvarı"],
        ["Trusted", "Windows AD", "Child domain'de user/cred → forest enum [[enum]]", "[[domainpriv]] domain trust · SID history · [[pivoting]]", "Child→parent trust key / `ExtraSids` golden ticket → Enterprise Admin [[domainpriv]]", "Cross-domain trust abuse (SID history)"],
        ["Hybrid", "Windows AD", "On-prem foothold + Entra/Azure AD Connect [[enum]]", "[[domainpriv]] hybrid identity · [[dumping]]", "Azure AD Connect / PHS cred → on-prem DA veya cloud pivot [[domainpriv]]", "Hybrid on-prem ↔ Entra ID kimlik köprüsü"],
        ["Reflection", "Windows AD", "Çok-hostlu chain: ilk host cred → sonraki host [[pivoting]]", "[[pivoting]] · [[preauth]] relay · [[acl]]", "Host-zinciri lateral hareket + relay/ACL → DA [[acl]]", "Çok-host lateral hareket + relay geri-yansıma"],
        ["Lustrous", "Windows AD", "Servis/host foothold → domain cred [[enum]]", "[[adcs]] ESC · [[acl]]", "ADCS sertifika şablonu (ESC) + ACL → DA [[adcs]]", "ADCS ağırlıklı sertifika eskalasyonu"],
        ["Kaiju", "Windows AD", "Çok-adımlı hard chain: servis RCE → pivot [[pivoting]]", "[[delegation]] · [[adcs]] · [[dumping]]", "Delegation + ADCS + DCSync kombine zinciri → DA [[dumping]]", "İleri seviye tam-zincir (delegation+ADCS+dump)"],
        ["Push", "Windows AD", "Web/servis foothold → domain user [[enum]]", "[[preauth]] spray · [[kerberos]]", "Spray → Kerberoast/AS-REP → user → DA [[kerberos]]", "Spray + roasting kombinasyonu"],
        ["Intercept", "Windows AD", "Coerce (`PetitPotam`/`Coercer`) + **relay interception** [[preauth]]", "[[preauth]] coerce+relay · [[adcs]] ESC8", "DC coerce → ADCS **ESC8** HTTP relay (`ntlmrelayx --adcs`) → DC sertifikası [[adcs]]", "Coerce + ADCS ESC8 (HTTP web enrollment relay)"]
      ]
    },
    {
      title: "Tablo 4 — PG Play / Diğer (Windows)",
      headers: ["Kutu", "Platform", "Foothold", "Ana AD Teknikleri", "PrivEsc", "Öğrettiği Ders"],
      rows: [
        ["Sams", "Windows", "Zayıf servis/paylaşım cred → düşük-yetki shell [[enum]]", "— (standalone)", "SeImpersonate veya writable binary → SYSTEM [[privesc]]", "Temel Windows enum + token privesc"],
        ["BTRSys", "Linux", "**WordPress** → LFI/plugin RCE → www-data (VulnHub tarzı)", "— (Linux)", "SUID/sudo/kernel misconfig → root [[privesc]]", "WordPress foothold + Linux privesc temelleri"],
        ["Kyoto", "Windows AD", "Mini-AD zinciri: user enum → AS-REP/spray [[preauth]]", "[[preauth]] AS-REP · [[kerberos]]", "Roast (**18200**/**13100**) → user → DA / SeImpersonate [[kerberos]]", "Küçük ölçekli tam-AD roasting pratiği"],
        ["Jordak", "Windows", "Web (Adminer/DB veya upload) → RCE → svc", "— (standalone)", "Writable servis / token privesc → SYSTEM [[privesc]]", "Web DB/upload RCE + servis privesc"],
        ["Vmdak", "Windows", "Web/CMS foothold → cred → düşük-yetki shell [[enum]]", "— (standalone)", "SeImpersonate / unquoted path → SYSTEM [[privesc]]", "CMS foothold + Windows servis/token privesc"]
      ]
    }
  ]
});
