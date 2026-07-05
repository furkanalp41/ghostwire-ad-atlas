/* Section 1 — Recon & nmap  (GOLD EXAMPLE / schema reference) */
window.GW.push({
  id: "recon",
  num: 1,
  navTitle: "Recon & nmap",
  title: "Recon & nmap",
  stage: "recon",
  intro:
    "<p>AD hedefinde ilk refleks: <strong>hangi portlar açık?</strong> Açık port seti sana neredeyse " +
    "her şeyi söyler — 88 varsa Kerberos oyununa girersin, 445 varsa SMB enum, 636/3268 varsa LDAP " +
    "dump, 5985 varsa evil-winrm hedefin var. Aşağıdaki <b>port → bölüm</b> tablosu bu kararı senin " +
    "yerine verir. Önce hızlı tespit, sonra tam port, sonra servis/versiyon, sonra hedefli NSE.</p>",
  callouts: [
    { kind: "tip", text: "**Refleks:** DC'nin FQDN'ini bulur bulmaz `/etc/hosts`'a ekle: `echo '$DC_IP $DC_HOST corp.local' | sudo tee -a /etc/hosts`. Kerberos ve LDAP FQDN ister; IP ile çoğu araç patlar." },
    { kind: "warn", text: "**Clock skew:** Kerberos araçları DC saatinden >5 dk sapmada `KRB_AP_ERR_SKEW` verir. `sudo ntpdate $DC_IP` veya `sudo rdate -n $DC_IP` ile senkronize et — bunu [[kerberos]] bölümünde de göreceksin." }
  ],
  tables: [
    {
      title: "AD Port Haritası — “bu portu gördün → şuraya git”",
      headers: ["Port", "Servis", "Anlamı / Ne yaparım", "Git →"],
      rows: [
        ["<span class='port-open'>53</span>", "DNS", "DC genelde DNS sunucusudur → domain adı, SRV kayıtları, zone transfer dene", "[[enum]]"],
        ["<span class='port-open'>88</span>", "Kerberos", "**Kesin DC.** AS-REP roast + Kerberoast + username enum sahnesi", "[[preauth]] · [[kerberos]]"],
        ["<span class='port-open'>135</span>", "MSRPC", "rpcclient / impacket endpoint mapper, DCOM, WMI exec yüzeyi", "[[enum]]"],
        ["<span class='port-open'>139/445</span>", "SMB", "Share enum, null session, RID brute, secretsdump, PtH exec", "[[enum]] · [[dumping]]"],
        ["<span class='port-open'>389/636</span>", "LDAP/LDAPS", "ldapsearch/ldapdomaindump, BloodHound ingest, ADCS enum", "[[enum]]"],
        ["<span class='port-open'>464</span>", "kpasswd", "Kerberos password change — ForceChangePassword sonrası ticket alma", "[[acl]]"],
        ["<span class='port-open'>593</span>", "RPC/HTTP", "ncacn_http — ADCS ESC8 relay yüzeyi olabilir", "[[adcs]]"],
        ["<span class='port-open'>1433</span>", "MSSQL", "xp_cmdshell, linked servers, impersonation, UNC hash yakalama", "[[mssql]]"],
        ["<span class='port-open'>3268/3269</span>", "Global Catalog", "Tüm forest'ı tek LDAP'tan sorgula (GC). Cross-domain enum", "[[enum]]"],
        ["<span class='port-open'>5985/5986</span>", "WinRM", "evil-winrm hedefi. Geçerli cred/hash ile shell", "[[dumping]]"],
        ["<span class='port-open'>9389</span>", "AD Web Services", "PowerShell AD module / soaphound kaynağı — kesin DC işareti", "[[enum]]"],
        ["<span class='port-open'>47001</span>", "WinRM (WSMan)", "5985 ile birlikte remoting açık göstergesi", "[[dumping]]"]
      ]
    }
  ],
  techniques: [
    {
      id: "quick-tcp",
      title: "Hızlı Tüm-Port Tespiti",
      term: "nmap full TCP sweep",
      when: "Yeni bir Windows/AD IP'si aldın (assumed-breach IP ya da external). İlk 30 saniyede hangi portların açık olduğunu görmek istiyorsun.",
      prereq: "Hedefe ağ erişimi. Başka hiçbir şey gerekmez.",
      commands: [
        { label: "nmap", code: "# 1) tüm portları hızlıca tara\nsudo nmap -p- --min-rate 5000 -T4 -Pn -oA nmap/allports $IP" },
        { label: "rustscan", code: "# alternatif: rustscan çok hızlı port bulur, nmap'e devreder\nrustscan -a $IP --ulimit 5000 -- -sCV -oA nmap/rustscan" }
      ],
      output: "Açık TCP portlarının listesi (ör. 53,88,135,139,389,445,464,593,636,3268,5985,9389). Bu set DC olduğunu doğrular.",
      next: "Açık portları gördün → **Servis/Versiyon + NSE** tekniğine geç, sonra port haritasından ilgili bölüme dallan.",
      stuck: "Hiç port yok gibi görünüyorsa `-Pn` eklediğinden emin ol (ping bloklu olabilir). `--min-rate` çok yüksekse UDP/filtre yüzünden port kaçabilir; şüpheliysen `-T4` ile tekrar tara.",
      boxes: ["Active", "Forest", "Sauna", "Resourced"],
      deeper: "S1ckB0y1337 · HackTricks → Pentesting Network"
    },
    {
      id: "svc-nse",
      title: "Servis / Versiyon + AD NSE Scriptleri",
      term: "nmap -sCV + smb/ldap/krb5 NSE",
      when: "Açık port setin var; şimdi domain adını, SMB imzalama durumunu, LDAP naming context'i ve DC saatini (clock skew için) çıkarmak istiyorsun.",
      prereq: "Bulunmuş açık portlar (özellikle 445, 389, 88).",
      commands: [
        { label: "nmap", code: "# 2) sadece açık portlarda derin tarama\nsudo nmap -p 53,88,135,139,389,445,464,593,636,3268,5985,9389 \\\n  -sCV -oA nmap/deep $IP" },
        { label: "nmap-nse", code: "# hedefli NSE: SMB güvenlik modu (signing!), LDAP rootDSE, Kerberos\nsudo nmap -p 445 --script \"smb-security-mode,smb2-security-mode,smb-os-discovery\" $IP\nsudo nmap -p 389 --script \"ldap-rootdse\" $IP\nsudo nmap -p 88 --script \"krb5-enum-users\" --script-args krb5-enum-users.realm='$DOMAIN' $IP" }
      ],
      output: "Domain/FQDN (smb-os-discovery → `corp.local`, `DC01`), SMB signing durumu (relay için kritik), LDAP rootDSE'de defaultNamingContext, DC clock skew.",
      next: "FQDN'i `/etc/hosts`'a ekle → [[enum]] ile null-session enum başlat. SMB signing **disabled/not required** ise [[preauth]] içindeki ntlmrelayx aklında olsun.",
      stuck: "`smb-os-discovery` boşsa SMBv1 kapalıdır (normal); `smb2-security-mode` kullan. NSE script bulunamıyorsa `sudo nmap --script-updatedb`.",
      boxes: ["Active", "Blackfield", "Return", "Cascade"],
      deeper: "HackTricks → SMB / LDAP enumeration"
    },
    {
      id: "dc-fqdn",
      title: "DC Tespiti, Domain/FQDN Çıkarma, /etc/hosts Refleksi",
      term: "domain discovery + hosts",
      when: "nmap'te 88+389+445+9389 birlikte açık → neredeyse kesin DC. Domain adını ve host adını hosts dosyasına yazıp Kerberos/LDAP araçlarını FQDN ile çalıştırmak istiyorsun.",
      prereq: "En az bir açık DC portu (88/389/445).",
      commands: [
        { label: "Linux", code: "# domain + hostname çek (kimlik gerekmez)\nnxc smb $IP\n# çıktı:  SMB  10.10.10.10  445  DC01  [*] Windows ... (name:DC01) (domain:corp.local)\n\n# hosts'a ekle (Kerberos/LDAP FQDN ister!)\necho '$DC_IP dc01.$DOMAIN $DOMAIN DC01' | sudo tee -a /etc/hosts" },
        { label: "Linux", code: "# LDAP anonymous ile naming context / domain teyidi\nldapsearch -x -H ldap://$DC_IP -s base namingContexts" }
      ],
      output: "`domain:corp.local (name:DC01)` satırı ve /etc/hosts'ta çözülen FQDN. Artık `nxc ... corp.local` ve `-k` (Kerberos) çalışır.",
      next: "Host çözünürlüğü tamam → [[enum]] (null session, rpcclient, ldapsearch, BloodHound).",
      stuck: "`nxc` domain'i boş dönerse SMB signing/host kapalı olabilir; `nmap --script smb-os-discovery` veya `rpcclient -U '' -N $IP` içinde `lsaquery` dene. FQDN çözülmüyorsa hosts satırındaki sıralamayı (IP FQDN kısa-ad) kontrol et.",
      boxes: ["Forest", "Sauna", "Support", "Intelligence"],
      deeper: "Sp4c3Tr4v3l3r/OSCP → Active Directory.md"
    },
    {
      id: "udp-dns",
      title: "UDP + DNS Recon (SRV, zone transfer)",
      term: "nmap -sU + dns SRV",
      when: "TCP setin hazır ama domain controller'ları/servisleri DNS SRV kayıtlarından doğrulamak veya subnet'teki diğer DC'leri bulmak istiyorsun.",
      prereq: "UDP 53 açık ya da DC IP bilinen.",
      commands: [
        { label: "nmap", code: "# önemli UDP portları (yavaş — sınırlı tut)\nsudo nmap -sU --top-ports 50 -oA nmap/udp $IP" },
        { label: "DNS", code: "# DC ve servis SRV kayıtları\nnslookup -type=SRV _ldap._tcp.dc._msdcs.$DOMAIN $DC_IP\ndig @$DC_IP SRV _kerberos._tcp.$DOMAIN\n# zone transfer denemesi (nadiren açık ama bedava)\ndig @$DC_IP $DOMAIN AXFR" }
      ],
      output: "SRV kayıtlarında `_ldap._tcp.dc._msdcs` → DC listesi; başarılı AXFR tüm host'ları verir (çok değerli, nadir).",
      next: "Ek DC/subnet bulduysan pivot gerekebilir → [[pivoting]]. Aksi halde [[enum]].",
      stuck: "AXFR `Transfer failed` normaldir. UDP taraması çok yavaşsa `--top-ports 20` yeter; DNS 53 zaten TCP'de görünür.",
      boxes: ["Intelligence", "Cascade"],
      deeper: "HackTricks → Pentesting DNS"
    }
  ]
});
