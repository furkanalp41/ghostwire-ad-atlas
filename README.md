# GHOSTWIRE — Domain Compromise Atlas

> Offline, aranabilir **Active Directory / Windows saldırı metodolojisi konsolu** — OSCP (AD seti + *Assembling the Pieces*) için notsuz hazır olmak üzere tasarlandı. TR açıklama · EN komut · tam offline.

**MÜHENDİS·HAYALET** — bir OSCP çalışma atlası. Her tekniğin başında *"NE ZAMAN / HANGİ SİNYAL?"* kutusu var: hangi enum çıktısını gördüğünde hangi tekniğe geçeceğini bir karar ağacı gibi söyler.

![status](https://img.shields.io/badge/sections-17-38BDF8) ![status](https://img.shields.io/badge/techniques-73-7CFF6B) ![status](https://img.shields.io/badge/commands-261-F5B301) ![offline](https://img.shields.io/badge/offline-file%3A%2F%2F-FF3B4E)

---

## Nasıl açılır

Build yok, bağımlılık yok. `index.html`'i tarayıcıda aç:

```bash
git clone https://github.com/<user>/ghostwire.git
cd ghostwire
xdg-open index.html      # veya dosyaya çift tıkla
```

Tamamen `file://` üzerinden çalışır — internet gerektirmez. (Fontlar Google Fonts'tan yüklenir; offline'da sistem fontlarına düşer, site tam çalışır.)

## Özellikler

- **Her bölüm ayrı bir sayfa** — sol menüden bir bölüme tıkla, sadece o bölüm gelir (hash-router, `#kerberos`). Uzun kaydırma yok.
- **İki tema** — `HAYALET` (nötr koyu) / `MÜHENDİS` (mavi), üstten tek tıkla.
- **Ctrl+K komut paleti** — teknik · komut · araç · CVE · kutu araması (fuzzy).
- **Canlı değişken paneli** — `$IP` `$DC_IP` `$DC_HOST` `$DOMAIN` `$USER` `$PASS` `$HASH` `$LHOST` gir, tüm komutlar anında güncellenir. `LOAD DEMO SET` / `RESET`.
- **Komut kopyalama** — her terminal bloğunda `COPY`; değişkenler yerine konarak kopyalanır.
- **MARK OWNED** — öğrendiğin teknikleri işaretle; hero istatistiği ve menü noktaları güncellenir (in-memory).
- **Attack-chain rail** — Recon → Enum → Cred → Kerberos → Lateral → PrivEsc → Domain Admin.
- **Node-graph hero** — kill-chain'i foothold'dan Domain Admin'e giden animasyonlu iz olarak gösterir.
- Klavye: `Ctrl+K`/`/` ara · `j`/`k` bölüm değiştir · `Esc` kapat.

## İçerik

17 bölüm · 73 teknik · 261 komut · 84 lab kutusu (HTB / PG Practice / VulnLab / PG Play).

| # | Bölüm | # | Bölüm |
|---|-------|---|-------|
| 00 | Metodoloji & Zihin Haritası | 09 | Windows Local PrivEsc |
| 01 | Recon & nmap | 10 | Domain PrivEsc & CVE'ler |
| 02 | Domain Enumeration | 11 | MSSQL Abuse |
| 03 | Pre-Auth Credential Access | 12 | Pivoting & Tunneling |
| 04 | Kerberos Attacks | 13 | Araç Cheat-Kartları |
| 05 | Delegation (Unconstrained/Constrained/RBCD) | 14 | Box-by-Box İndeksi |
| 06 | ACL / Object Abuse | 15 | Full Chain (Assembling the Pieces) |
| 07 | AD CS (Certipy, ESC1–16) | 16 | Kaynaklar |
| 08 | Credential Dumping & Lateral | | |

Her teknik 7 alanlı şablona uyar: 🎯 Ne zaman · 🧩 Ön koşul · ⚙️ Komut(lar) · 📤 Çıktı · 🔗 Sonra ne · ❌ Takılırsan · 🗂 Görüldüğü kutular.

## Proje yapısı

```
index.html          # kabuk (sidebar + header + hero + panel + palette)
assets/
  styles.css        # tasarım sistemi (ghost/engineer temaları)
  app.js            # motor: router, render, arama, kopyalama, değişkenler
data/
  00..16-*.js       # her bölüm bir veri dosyası → window.GW.push({...})
tools/
  validate.js       # şema/placeholder denetleyici (boş alan = FAIL)
  report.js         # manifest.json + kapsam raporu üretir
manifest.json       # kapsam durumu
```

İçerik düzenlemek için ilgili `data/NN-*.js` dosyasını düzenle, sonra `node tools/validate.js` çalıştır.

## Kaynaklar

PEN-200 müfredatı, HackTricks (AD Methodology), ired.team, S1ckB0y1337 Active-Directory-Exploitation-Cheat-Sheet, PayloadsAllTheThings, 0xdf, The Dog Whisperer's Handbook (BloodHound Cypher), GOAD. Tam liste **Kaynaklar** bölümünde.

## Yasal / Etik

Bu **eğitim + yetkilendirilmiş pentest / OSCP lab** materyalidir. Teknikler kamuya açık müfredat ve repolardan derlenmiştir. Yalnızca sahip olduğun veya test etme iznin olan sistemlerde kullan.

## Lisans

MIT — bkz. [LICENSE](LICENSE).
