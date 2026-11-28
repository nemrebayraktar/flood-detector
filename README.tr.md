# SYN Flood Detector (SYN Flood Dedektörü)

**🇬🇧 English: [README.md](README.md)**

Linux, macOS ve Windows'ta çalışan hafif bir **SYN flood / DoS saldırısı tespit
sensörü**. Ağ kartından ya da bir trafik kayıt dosyasından TCP el sıkışmalarını
izler. SYN flood saldırısını üç istatistiksel sinyali birlikte değerlendirerek
yakalar. Saldırı başlayınca ve bitince Telegram'dan haber verir, SIEM'e
aktarılabilen loglar yazar ve Linux'ta güvenlik duvarı kuralını kendisi uygular.

## Neden yapıldı?

Büyük servisler CDN'lerin ve DDoS koruma hizmetlerinin arkasında durur. Küçük
sunucularda, oyun sunucularında, ev lablarında ve kurum içi servislerde ise
çoğu zaman **saldırıyı fark edecek bir göz** yoktur. Sunucu yavaşlar ya da
erişilemez olur ve kimse nedenini bilmez. Bu proje bir SOC analistinin yaptığı
işi otomatikleştiriyor: saldırıyı **tespit et**, **haber ver**, **kayda geçir**,
**önlem al**, **raporla**.

## SYN flood nedir?

Bir siteye bağlandığında cihazın ile sunucu **üçlü el sıkışma** yapar:

```
 İstemci                        Sunucu
   │ ──── SYN ──────────────────▶ │   "Bağlanmak istiyorum"
   │ ◀─── SYN-ACK ─────────────── │   "Tamam"      ← sunucu hafızada yer ayırır
   │ ──── ACK ──────────────────▶ │   "Başlayalım" ← bağlantı kuruldu
```

Sunucu SYN'i alınca bağlantı için yer ayırır ve son ACK'yı bekler. Bu sürede
bağlantı **yarı-açık** durumdadır. **SYN flood** saldırısında saldırgan
saniyede binlerce SYN gönderir ama el sıkışmayı hiç tamamlamaz, çoğu zaman da
sahte IP adresleri kullanır. Sunucunun bağlantı tablosu dolar ve **gerçek
kullanıcılar bağlanamaz**. Sisteme sızılmaz, veri çalınmaz. Hedef
erişilebilirliktir. Bu yüzden bu bir **DoS** (hizmet engelleme) saldırısıdır.
Aynı anda çok sayıda makineden yapılırsa **DDoS** adını alır.

## Nasıl tespit ediyor?

Tek bir ölçüye bakmak yanlış alarm üretir, çünkü kampanya günündeki bir
alışveriş sitesine de çok sayıda SYN gelir. Sensör her zaman penceresinde üç
sinyale bakar:

| Sinyal | Normal trafik | SYN flood |
|---|---|---|
| **SYN hızı** (saniyedeki SYN) | olağan seviyede | çok yüksek |
| **Yarı-açık oranı** (cevapsız kalan SYN'ler) | ~%0 | ~%100 |
| **Kaynak çeşitliliği** (farklı IP sayısı) | normal | yüzlerce (sahte) |

Bir pencere ancak **hız VE yarı-açık oranı birlikte** eşiği geçerse saldırı
sayılır. Yoğun ama sağlıklı trafik el sıkışmalarını tamamladığı için saldırı
sanılmaz.

## Hızlı başlangıç

```bash
git clone https://github.com/nemrebayraktar/syn-flood-detector.git
cd syn-flood-detector
pip install -e ".[live]"
syn-flood-detector demo      # güvenli: simüle edilmiş saldırı, root ve ağ gerekmez
```

| Komut | Ne yapar | Root gerekir mi? |
|---|---|---|
| `demo` | Normal → saldırı → toparlanma senaryosunu simüle eder | hayır |
| `simulate --pcap saldiri.pcap` | Senaryoyu Wireshark'ta açılabilen gerçek bir `.pcap` dosyasına yazar | hayır |
| `replay kayit.pcap` | Herhangi bir `.pcap` / `.pcapng` kaydını analiz eder | hayır |
| `monitor --iface en0 --port 80` | Gerçek ağ kartını canlı izler | **evet** |

**Deneyler:**

```bash
syn-flood-detector demo --attack-rate 120                      # yavaş saldırı: yakalanmaz
syn-flood-detector demo --attack-rate 120 --rate-threshold 60  # eşik düşürülünce: yakalanır
syn-flood-detector demo --rate-threshold 20                    # aşırı hassas: yanlış alarm
syn-flood-detector demo --platform windows                     # Windows kuralını gör
```

## Canlı izleme (kendi bilgisayarında)

```bash
sudo syn-flood-detector monitor --iface en0 --duration 60
```

Bu komut ağ kartını 60 saniye boyunca dinler. Normal internet kullanımında tüm
pencereler `clean` çıkmalı, yani yanlış alarm olmamalı. `--duration`
vermezsen Ctrl+C'ye basana kadar çalışır.

- `sudo: command not found` hatası alırsan (conda ya da sanal ortam kullanıyorsan):
  `sudo "$(which syn-flood-detector)" monitor --iface en0`
- Hangi ağ kartını kullandığını öğrenmek için Mac'te
  `route -n get default | grep interface`, Linux'ta `ip route | grep default`
  komutunu çalıştır. Mac'te WiFi genelde `en0`'dır.

## Telegram alarmı kurulumu (5 dakika)

Her saldırı için iki mesaj gelir: biri başlarken, biri biterken.

1. Telegram'da **@BotFather**'ı aç, `/newbot` yaz ve adımları izle. Sana
   `123456789:AA...` gibi bir **bot token** verecek.
2. Yeni botunla bir sohbet aç ve ona herhangi bir mesaj gönder.
3. Tarayıcıda `https://api.telegram.org/bot<TOKEN>/getUpdates` adresini aç.
   Cevapta `"chat":{"id":123456789` kısmındaki sayı senin **chat id**'n.
4. Güvenli demoyla test et:

   ```bash
   export SFD_TELEGRAM_TOKEN="123456789:AA..."
   export SFD_TELEGRAM_CHAT_ID="123456789"
   syn-flood-detector demo --telegram
   ```

   Telefonuna önce 🔴 "SYN flood detected", sonra 🟢 "SYN flood ended" mesajı gelmeli.

> Token bir şifre gibidir. Koda yazma, GitHub'a yükleme. Sadece ortam
> değişkeninde ya da servisin `env` dosyasında tut.

## Gerçek sisteme kurulum

- **Kurulum rehberi** (Linux/macOS servisi, Windows, Telegram, SIEM): [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- **Test rehberi** (simülasyondan izole sanal makine labına 4 seviye): [docs/LAB.md](docs/LAB.md)

```bash
sudo ./deploy/install-linux.sh    # Linux sunucu: systemd servisi olarak kurar
sudo ./deploy/install-macos.sh    # macOS: launchd servisi olarak kurar
```

## Lisans

MIT. **Geliştiren:** Necdet Emre Bayraktar
