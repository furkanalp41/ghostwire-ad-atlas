/* Section 0 — Metodoloji & Zihin Haritası (overview: intro + tables + steps, no techniques) */
window.GW.push({
  id: "method",
  num: 0,
  navTitle: "Metodoloji",
  title: "Metodoloji & Zihin Haritası",
  stage: "recon",
  intro:
    "<p>Active Directory saldırısı rastgele araç denemek değil; <strong>tekrarlanabilir bir yaşam " +
    "döngüsüdür</strong>. Her kutu, her sınav aynı akışı izler: dışarıdan bir ayak izi bul → içeride " +
    "enum et → kimlik bilgisi topla → o kimlikle yanlara sıçra → yetki yükselt → Domain Admin. " +
    "Takıldığın her nokta aslında <b>&quot;elimdeki hangi çıktı hangi tekniği açar?&quot;</b> " +
    "sorusunun cevabıdır. Bu bölüm o haritayı verir.</p>" +
    "<p><b>Yaşam döngüsü (her aşama bir bölüme denk gelir):</b></p>" +
    "<ul>" +
    "<li><b>1. External / Foothold</b> — İnternete/subnet'e bakan yüzeyi tara, ilk portları ve DC'yi bul, " +
    "ilk geçerli kimliği (guest/anon/spray/AS-REP) ele geçir. → [[recon]] · [[preauth]]</li>" +
    "<li><b>2. Enumeration</b> — Domain'i haritalandır: kullanıcılar, gruplar, share'ler, GPO, ACL, " +
    "BloodHound ile en kısa yol. → [[enum]]</li>" +
    "<li><b>3. Credential Access</b> — Kerberoast / AS-REP roast / LSASS / SAM / NTDS ile secret çıkar, " +
    "hash'i kır ya da doğrudan kullan (PtH/PtT). → [[kerberos]] · [[dumping]]</li>" +
    "<li><b>4. Lateral Movement</b> — Ele geçen cred/hash ile başka host'lara geç (WinRM, SMB exec, WMI, " +
    "PtH/PtT), password reuse'u sömür. → [[dumping]] · [[pivoting]]</li>" +
    "<li><b>5. Privilege Escalation (host)</b> — Local admin/SYSTEM ol; token, servis, LAPS/gMSA, " +
    "unquoted path. → [[privesc]]</li>" +
    "<li><b>6. Domain Privilege Escalation</b> — ACL abuse, delegation, ADCS (ESC1-8), MSSQL linked " +
    "servers ile domain düzeyinde hak topla. → [[acl]] · [[delegation]] · [[adcs]] · [[mssql]] · [[domainpriv]]</li>" +
    "<li><b>7. Domain Admin / Persistence</b> — DCSync ile krbtgt çek, Golden/Silver ticket, tam " +
    "hakimiyet ve kalıcılık. → [[dumping]] · [[domainpriv]]</li>" +
    "</ul>" +
    "<p>Kaybolduğunda bu döngünün <b>bir önceki adımına</b> dön: elinde ne var, o ne açar? Aşağıdaki " +
    "<b>cred takip şablonu</b> bu soruyu senin için hep açık tutar.</p>",
  callouts: [
    { kind: "tip", text: "**Assumed-breach vs external-first:** OSCP AD seti sana genelde **bir düşük-yetkili domain kullanıcısı verir** (assumed-breach) — o zaman [[recon]]/[[preauth]]'u atla, doğrudan [[enum]] + BloodHound'a geç. HTB/PG kutuları çoğunlukla **external-first**'tür — önce port tara, ilk foothold'u kendin bul. Hangi moddasın, ilk 2 dakikada karar ver; yanlış modda saatler kaybedilir." },
    { kind: "warn", text: "**Not tutmadan hareket etme.** Her ele geçen kullanıcı/hash/ticket'ı ANINDA cred tablosuna yaz: nereden geldi, nerede işe yaradı. AD'de %80 ilerleme *&quot;bu cred başka yerde de geçerli mi?&quot;* ile olur — `crackmapexec`/`nxc` ile spray et. Yazmazsan hangi secret'ı denediğini unutur, aynı yolu iki kez yürürsün. `-o` ile nmap çıktısını, tmux/`script` ile terminali kaydet." }
  ],
  tables: [
    {
      title: "Kimlik Bilgisi Takip Şablonu — her secret'ı buraya yaz",
      headers: ["Kaynak (host)", "Kullanıcı", "Secret Tipi", "Değer (kısalt)", "Nereden Geldi", "Nerede İşe Yaradı"],
      rows: [
        ["DC01", "`svc-web`", "NT hash", "`aad3b...:31d6c...`", "Kerberoast → hashcat **13100**", "WinRM DC01 · SMB FILE01 (**reuse!**)"],
        ["FILE01", "`j.smith`", "cleartext", "`Summer2024!`", "share'de `passwords.xlsx`", "spray → 3 host'ta admin"],
        ["WS01", "`Administrator`", "NT hash", "`...:8846f...`", "LSASS dump (nanodump)", "PtH → FILE01 local admin"],
        ["—", "`m.jones`", "TGT (.ccache)", "`m.jones.ccache`", "AS-REP roast → **18200**", "PtT → LDAP enum (BloodHound)"],
        ["*(şablon)*", "*(user)*", "*(pass/NT/AES/TGT/cert)*", "*(ilk 6 hane)*", "*(hangi teknik)*", "*(spray sonucu)*"]
      ]
    },
    {
      title: "Assumed-Breach vs External-First — hangi moddayım?",
      headers: ["Boyut", "External-First", "Assumed-Breach"],
      rows: [
        ["Başlangıç", "Sadece IP/subnet, kimlik yok", "Bir düşük-yetkili domain cred verilir (`user:pass`)"],
        ["İlk hamle", "Port tara → foothold ara ([[recon]] → [[preauth]])", "Doğrudan auth'lı enum ([[enum]] + BloodHound)"],
        ["Preauth aşaması", "Kritik: guest/anon, username enum, AS-REP, spray", "Genelde atlanır — zaten cred var"],
        ["Tipik yer", "HTB / PG Practice / VulnLab kutuları", "**OSCP sınav AD seti**, çoğu kurumsal engagement"],
        ["Ana risk", "Foothold'da takılıp tarama döngüsüne girmek", "Verilen cred'i **spray/BloodHound'a sokmayı** atlamak"],
        ["Zihniyet", "&quot;Nasıl içeri girerim?&quot;", "&quot;Bu cred beni nereye kadar taşır?&quot;"]
      ]
    },
    {
      title: "AD Saldırı Yaşam Döngüsü → Bölüm Haritası",
      headers: ["Aşama", "Ne yaparım", "Bölüm"],
      rows: [
        ["1 · Recon / Foothold", "Port tara, DC + domain/FQDN bul, `/etc/hosts`, ilk kimliği ele geçir", "[[recon]] · [[preauth]]"],
        ["2 · Enumeration", "Users/groups/shares/GPO/ACL çıkar, BloodHound ile shortest-path", "[[enum]]"],
        ["3 · Credential Access", "Kerberoast (**13100**), AS-REP (**18200**), LSASS/SAM/NTDS dump", "[[kerberos]] · [[dumping]]"],
        ["4 · Lateral Movement", "PtH/PtT, WinRM/SMB/WMI exec, password reuse spray", "[[dumping]] · [[pivoting]]"],
        ["5 · Privesc (host)", "Local admin/SYSTEM: token, servis, LAPS/gMSA, unquoted path", "[[privesc]]"],
        ["6 · Domain Privesc", "ACL abuse, delegation, ADCS ESC1-8, MSSQL linked servers", "[[acl]] · [[delegation]] · [[adcs]] · [[mssql]] · [[domainpriv]]"],
        ["7 · Domain Admin / Persistence", "DCSync krbtgt, Golden/Silver ticket, tam hakimiyet", "[[dumping]] · [[domainpriv]]"]
      ]
    }
  ],
  steps: [
    {
      title: "1) Yeniden enum et — gözden kaçan bir şey vardır",
      desc: "Takılmanın #1 sebebi **eksik enum'dur**. Yeni ele geçen HER cred ile enum'u SIFIRDAN tekrarla; düşük-yetkili kullanıcının göremediği share/ACL, yeni cred ile açılır. Auth'lı `nxc` ile kullanıcı, grup, share, pass-policy dök.",
      commands: [
        { label: "Linux", code: "# yeni cred ile TAM re-enum — her secret sonrası tekrarla\nnxc smb $DC_IP -u '$USER' -p '$PASS' --users --groups --shares --pass-pol\nnxc smb $DC_IP -u '$USER' -p '$PASS' --rid-brute 4000" }
      ]
    },
    {
      title: "2) Password spray — elindeki her secret'ı domain'e yay",
      desc: "Ele geçen parola/hash büyük ihtimalle **başka bir hesapta da geçerlidir**. Kullanıcı listesine karşı spray et. **Lockout policy'ye dikkat** ([[enum]]'da `--pass-pol` ile öğren) — hesap başına 1-2 deneme, aralarda bekle.",
      commands: [
        { label: "Linux", code: "# tek parolayı tüm kullanıcılara dene (yavaş, lockout-güvenli)\nnxc smb $DC_IP -u users.txt -p '$PASS' --continue-on-success\n# ele geçen NT hash'i de spray et (Pass-the-Hash)\nnxc smb $DC_IP -u users.txt -H $HASH --continue-on-success" }
      ]
    },
    {
      title: "3) BloodHound — shortest-path to Domain Admin",
      desc: "Manuel takılıyorsan grafik seni çözer. Auth'lı collector çalıştır, `SharpHound`/`bloodhound-python` JSON'ını yükle, **&quot;Shortest Paths to Domain Admins&quot;** ve **&quot;Shortest Paths from Owned Principals&quot;** sorgularını çalıştır. Owned işaretini koy.",
      commands: [
        { label: "Linux", code: "# uzaktan collect (host'a dokunmadan)\nbloodhound-python -u '$USER' -p '$PASS' -d $DOMAIN -dc $DC_HOST -ns $DC_IP -c All --zip" },
        { label: "Windows", code: "# host içindeysen\n.\\SharpHound.exe -c All --zipfilename bh.zip" }
      ]
    },
    {
      title: "4) ACL kontrol et — kullanıcın hangi objeye yazabiliyor?",
      desc: "BloodHound bir kenar (edge) gösterdiyse doğrula. `GenericAll`, `GenericWrite`, `WriteDacl`, `ForceChangePassword`, `AddMember` gibi haklar doğrudan yol açar → [[acl]]. Owned kullanıcının outbound object-control'ünü ara.",
      commands: [
        { label: "PowerShell", code: "# PowerView: bu kullanıcının kontrol ettiği objeler\nImport-Module .\\PowerView.ps1\nGet-DomainObjectAcl -Identity '$USER' -ResolveGUIDs |\n  ? { $_.SecurityIdentifier -match (ConvertTo-SID '$USER') }" },
        { label: "Linux", code: "# Linux'tan ACL enum\nnxc ldap $DC_IP -u '$USER' -p '$PASS' -M daclread -o TARGET='$TARGET' ACTION=read" }
      ]
    },
    {
      title: "5) Password reuse dene — share/config/history'yi tara",
      desc: "İnsanlar parolayı tekrar kullanır ve dosyalara yazar. Erişebildiğin her share'i `passwords`, `*.config`, `web.config`, `unattend.xml`, PowerShell history için tara. AD `description` alanına parola yazan admin sık görülür.",
      commands: [
        { label: "Linux", code: "# tüm okunabilir share'lerde parola avı\nnxc smb $DC_IP -u '$USER' -p '$PASS' -M spider_plus\n# user description alanında parola (klasik)\nnxc ldap $DC_IP -u '$USER' -p '$PASS' --query \"(objectClass=user)\" \"sAMAccountName description\"" }
      ]
    },
    {
      title: "6) LAPS / gMSA — makine-yönetimli parolaları oku",
      desc: "Local admin parolaları çoğu ortamda **LAPS** ile yönetilir; okuma hakkın varsa cleartext local admin gelir. Servis hesapları **gMSA** olabilir; `ReadGMSAPassword` hakkın varsa NT hash'i çekersin → [[privesc]] / [[domainpriv]].",
      commands: [
        { label: "Linux", code: "# LAPS parolasını oku (hakkın varsa)\nnxc ldap $DC_IP -u '$USER' -p '$PASS' -M laps\n# gMSA parolasını çek\nnxc ldap $DC_IP -u '$USER' -p '$PASS' --gmsa" }
      ]
    },
    {
      title: "7) Yeni subnet gördün mü? — pivot kur",
      desc: "Ele geçen host, senin ulaşamadığın bir iç subnet'e bakıyor olabilir (ör. `10.10.20.0/24`). Route/interface/ARP'ı incele, sonra proxychains + ligolo-ng/chisel ile o subnet'i tara → [[pivoting]]. Yeni subnet = döngünün başına dön (1. adım).",
      commands: [
        { label: "Windows", code: "# host içi ağ keşfi — başka subnet var mı?\nipconfig /all\nroute print\narp -a" }
      ]
    }
  ]
});
