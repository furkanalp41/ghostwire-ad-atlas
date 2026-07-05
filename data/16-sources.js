/* Section 16 — Kaynaklar & Referanslar */
window.GW.push({
  id: "sources",
  num: 16,
  navTitle: "Kaynaklar",
  title: "Kaynaklar & Referanslar",
  stage: "",
  intro:
    "<p>Bu rehberin her tekniği aşağıdaki kamuya açık eğitim kaynaklarından derlendi. Sınav/lab " +
    "metodolojisidir — komutları körlemesine kopyalamak yerine <b>neden</b> çalıştıklarını bu " +
    "kaynaklardan öğren. Her karta <code>note</code> olarak <b>ne için</b> kullanacağını yazdım.</p>" +
    "<p><strong>Offline çalış:</strong> OSCP sınavında internet <u>yoktur</u> (yalnızca sınırlı " +
    "referans izinli). Bu repoları <b>önceden klonla</b> ve local'de tut: " +
    "<code>git clone --depth 1 &lt;repo&gt;</code>. Özellikle S1ckB0y1337 cheat-sheet'i, " +
    "PayloadsAllTheThings ve Sp4c3Tr4v3l3r/OSCP'yi bir <code>~/oscp/refs/</code> klasöründe " +
    "grep'lenebilir tut. HackTricks'i <code>httrack</code> ya da <code>book.hacktricks.wiki</code> " +
    "git mirror'ı ile mirror'la; s0cm0nkey ve ired.team sayfalarını PDF/HTML olarak indir.</p>" +
    "<p>Araç kaynak repolarını da (impacket, NetExec, Certipy, BloodHound) klonla — sürüm " +
    "farklarında flag/çıktı değişir, doğru referans elindeki sürümün README/wiki'sidir.</p>",
  callouts: [
    { kind: "tip", text: "**Grep refleksi:** Bir teknik hatırlamıyorsan `grep -ri 'kerberoast' ~/oscp/refs/` ile klonladığın cheat-sheet'lerde ara. Local markdown, internetten hızlıdır ve sınavda kesintisizdir." },
    { kind: "warn", text: "**Sürüm tuzağı:** `impacket`, `NetExec`, `Certipy` sürüm atladığında komut adı/flag değişir (ör. `crackmapexec`→`nxc`, Certipy `find` çıktısı). Kopyaladığın komut patlıyorsa **elindeki sürümün** README'sine bak, blog yaşı önemli. Tüm zincir için [[fullchain]], araç kartları için [[tools]]." }
  ],
  sources: [
    {
      name: "S1ckB0y1337 — Active-Directory-Exploitation-Cheat-Sheet",
      url: "https://github.com/S1ckB0y1337/Active-Directory-Exploitation-Cheat-Sheet",
      note: "**Altın standart.** AD saldırı zincirinin tek sayfalık en iyi özeti — enum, Kerberoast/AS-REP, delegation, ACL abuse, DCSync, persistence hepsi kopyala-çalıştır komutlarla. Sınav öncesi baştan sona oku, offline klonla."
    },
    {
      name: "swisskyrepo — PayloadsAllTheThings › Active Directory Attack.md",
      url: "https://github.com/swisskyrepo/PayloadsAllTheThings",
      note: "`Methodology and Resources/Active Directory Attack.md` — her saldırı için hem Linux (impacket/nxc) hem Windows (Rubeus/PowerView) varyantı. En geniş komut arşivi; bir tekniğin alternatif syntax'ını ararken ilk bakılacak yer."
    },
    {
      name: "Sp4c3Tr4v3l3r — OSCP › Active Directory.md",
      url: "https://github.com/Sp4c3Tr4v3l3r/OSCP",
      note: "**Priv-req tablosu** için birebir OSCP odaklı not seti — hangi saldırı hangi yetkiyi (creds/SPN/ACL) ister, adım adım. Sınav formatına en yakın, kısa ve öz. [[method]] karar akışını buradan besledik."
    },
    {
      name: "verylazytech — OSCP-Resources",
      url: "https://github.com/verylazytech",
      note: "Toparlanmış OSCP kaynak/komut koleksiyonu — hızlı hatırlatma kartları, tek satırlık komutlar. AD dışı (web, buffer overflow, Linux/Win privesc) için de derli toplu bir index."
    },
    {
      name: "rkhal101 — Hack-the-Box-OSCP-Preparation (Rana Khalil / TJ Null)",
      url: "https://github.com/rkhal101",
      note: "TJ Null OSCP-benzeri kutu listesine göre yazılmış **Rana Khalil writeup** derlemesi — her kutu için metodoloji ve düşünce süreci. Kutu pratiği yaparken takıldığında bakılacak referans writeup kaynağı."
    },
    {
      name: "HackTricks — Active Directory Methodology",
      url: "https://book.hacktricks.wiki",
      note: "`windows-hardening/active-directory-methodology` — her tekniğin derin teori + araç kullanımı. AS-REP, Kerberoast, delegation (unconstrained/constrained/RBCD), DCSync, ADCS ESC1-16 için en kapsamlı açıklama. Mutlaka mirror'la."
    },
    {
      name: "ired.team — AD / Kerberos abuse",
      url: "https://www.ired.team",
      note: "`offensive-security/active-directory` — Kerberos iç işleyişi (TGT/TGS, S4U2Self/S4U2Proxy), Golden/Silver ticket, delegation abuse lab-tarzı derin anlatım. Bir saldırının **neden** işlediğini anlamak için en iyi kaynak."
    },
    {
      name: "s0cm0nkey — Security Reference Guide › Attacking Active Directory",
      url: "https://s0cm0nkey.gitbook.io",
      note: "Devasa araç + teknik index'i — her AD saldırısı için hangi araçlar var, linkleriyle. Bir işi yapacak aracı hatırlamadığında (ör. 'BloodHound ingestor alternatifleri') bakılacak katalog."
    },
    {
      name: "0xdf — Cheatsheets / OffSec writeups",
      url: "https://0xdf.gitlab.io",
      note: "**TJ Null listesine eşlemeli** yüksek kaliteli HTB writeup'ları + `cheatsheets/offsec` sayfası. Bir AD kutusunun tam çözüm mantığını görmek için altın kaynak; komutları gerçek çıktılarla gösterir."
    },
    {
      name: "hausec — The Dog Whisperer's Handbook (BloodHound Cypher cheatsheet)",
      url: "https://hausec.com",
      note: "BloodHound için hazır **Cypher sorguları** — 'shortest path to DA', 'kerberoastable users', 'unconstrained delegation' custom query'leri. Neo4j konsolunda çalıştırılacak sorgular; [[tools]] Cypher kartına bak."
    },
    {
      name: "OffSec PEN-200 — AD modülleri",
      url: "https://portal.offsec.com",
      note: "**Resmi müfredat.** *Active Directory Introduction & Enumeration*, *Lateral Movement in AD*, *AD Persistence* ve **Module 24 — Assembling the Pieces** (uçtan uca lab). Sınavda beklenen yöntem birebir buradan; [[fullchain]] bu modül mantığını izler."
    },
    {
      name: "Orange-Cyberdefense — GOAD (Game of Active Directory)",
      url: "https://github.com/Orange-Cyberdefense/GOAD",
      note: "**Pratik lab kurulumu.** Vulnerable multi-domain/forest AD ortamını kendi makinende ayağa kaldırır — delegation, ADCS, trust, ACL saldırılarını güvenli/yetkili ortamda dene. Sınav öncesi kas hafızası için birebir."
    },
    {
      name: "Denis Isakov — Pentesting Active Directory and Windows-based Infrastructure (Packt)",
      url: "https://www.packtpub.com",
      note: "**Kitap.** AD pentest'i temelden ileri seviyeye anlatan referans; enum, credential access, lateral movement, persistence ve tespit-kaçınma bölümleriyle sistematik bir okuma. Metodolojiyi oturtmak için."
    },
    {
      name: "ly4k — Certipy",
      url: "https://github.com/ly4k/Certipy",
      note: "ADCS saldırı aracının kaynağı + README — ESC1-16 enum ve exploit (`find`, `req`, `auth`, `shadow`, `relay`). Sürüme göre komut değiştiği için doğru syntax her zaman elindeki sürümün README'sidir. [[adcs]] için zorunlu."
    },
    {
      name: "Pennyw0rth — NetExec (nxc)",
      url: "https://github.com/Pennyw0rth/NetExec",
      note: "CrackMapExec'in aktif fork'u — SMB/LDAP/WinRM/MSSQL enum, spraying, PtH, secretsdump, modüller (`--gmsa`, `--ntds`, `-M` modülleri). Wiki'sinde protokol başına tüm flag'ler. Enum ve lateral movement'ın belkemiği."
    },
    {
      name: "fortra — impacket",
      url: "https://github.com/fortra/impacket",
      note: "AD saldırısının İsviçre çakısı: `GetNPUsers`, `GetUserSPNs`, `secretsdump`, `psexec/wmiexec/smbexec`, `ntlmrelayx`, `ticketer`, `getST`. `examples/` klasöründeki scriptler doğrudan sınav araçları. Offline klonla."
    },
    {
      name: "SpecterOps — BloodHound CE",
      url: "https://github.com/SpecterOps/BloodHound",
      note: "AD attack-path grafiği (Community Edition). SharpHound/`bloodhound-python` ile topla, Neo4j+web UI'da 'shortest path to Domain Admins' çıkar. Delegation/ACL/Kerberoast hedeflerini görselleştirmenin standart yolu."
    }
  ]
});
