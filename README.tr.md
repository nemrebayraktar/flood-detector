# Flood Detector

**🇬🇧 English: [README.md](README.md)**

Linux, macOS ve Windows'ta çalışan hafif bir **flood / DoS saldırısı tespit
sensörü**. Ağ kartını ya da bir trafik kayıt dosyasını izler ve dört saldırı
türünü yakalar: **TCP SYN flood, UDP flood, ICMP (ping) flood ve DNS/NTP
amplification**. Saldırı başlayınca ve bitince Telegram'dan haber verir, SIEM'e
aktarılabilen loglar yazar, gelen ve giden trafiği özetler, her saldırı için
güvenlik duvarı kuralı üretir. Linux'ta bu kuralları kendisi uygular.

## Neden yapıldı?

Büyük servisler CDN'lerin ve DDoS koruma hizmetlerinin arkasında durur. Küçük
sunucularda, oyun sunucularında, ev lablarında ve kurum içi servislerde ise
çoğu zaman **saldırıyı fark edecek bir göz** yoktur. Sunucu yavaşlar ya da
erişilemez olur ve kimse nedenini bilmez. Bu proje bir SOC analistinin yaptığı
işi otomatikleştiriyor: saldırıyı **tespit et**, **haber ver**, **kayda geçir**,
**önlem al**, **raporla**.

## Dört saldırı

Dördü de **DoS** (hizmet engelleme) saldırısıdır. Sisteme sızılmaz, veri
çalınmaz, hedef servisi erişilemez kılmaktır. Aynı anda çok sayıda makineden
yapılırsa **DDoS** adını alır.

**SYN flood (TCP).** Her TCP bağlantısı üçlü el sıkışmayla başlar: istemci
SYN gönderir, sunucu SYN-ACK ile cevap verip hafızada yer ayırır, istemci ACK
ile bağlantıyı kurar. Saldırgan binlerce SYN gönderir ama el sıkışmayı hiç
tamamlamaz. Sunucunun tablosu **yarı-açık** bağlantılarla dolar ve gerçek
kullanıcılar bağlanamaz.

**UDP flood.** UDP'de el sıkışma yoktur, paketler doğrudan gelir. Saldırgan
çok sayıda (çoğu sahte) adresten rastgele portlara paket yağdırır. Makine
bunları işlemek için işlemci ve bant genişliği harcar.

**ICMP flood (ping seli).** Saniyede binlerce ping. Her birine cevap verildiği
için kurbanın çıkış bant genişliği de dolar.

**Amplification (DNS, NTP, memcached…).** Saldırgan açık sunuculara küçük
sorgular yollar, ama gönderen adresi olarak **senin adresini** yazar. Sunucular
büyük cevaplarını sana gönderir. 60 baytlık bir DNS sorgusu 3.000 baytlık bir
cevap üretebilir. Saldırgan böylece gücünü katlar ve sana hiç doğrudan dokunmaz.

## Nasıl tespit ediyor?

Trafik 5 saniyelik pencerelere bölünür ve her pencerede dört saldırıya da
bakılır:

| Saldırı | Sinyal | Varsayılan eşik | Yanlış alarmı nasıl önlüyor? |
|---|---|---|---|
| **SYN flood** | SYN hızı **ve** yarı-açık oranı | 150 SYN/s ve %80 | Yoğun ama sağlıklı trafik el sıkışmalarını tamamlar |
| **UDP flood** | **istenmemiş** gelen UDP hızı | saniyede 500 paket | Senin başlattığın trafiğe gelen cevaplar (DNS, QUIC video, oyun) **istenmiş** sayılır |
| **ICMP flood** | sana gelen ping | saniyede 100 | Sadece sana gelen pingler sayılır, seninkiler sayılmaz |
| **Amplification** | DNS (53), NTP (123), memcached (11211) gibi portlardan gelen istenmemiş UDP | 300 KB/s | Kendi DNS sorgularının cevapları istenmiş sayılır. Bu paketler UDP flood'a da eklenmez |

**İstenmiş / istenmemiş UDP ne demek?** Bilgisayarın bir sunucuya UDP
gönderirse, o sunucudan iki dakika içinde gelen cevaplar *istenmiş* sayılır.
Bu, TCP'deki tamamlanmış el sıkışmanın UDP karşılığı. Böylece YouTube'u QUIC
üzerinden saniyede binlerce paketle izleyen bir dizüstü alarm vermez, ama aynı
hızda kimsenin istemediği paketler gelirse hemen yakalanır.

**Yön.** Canlı izlemede sensör bilgisayarının IPv4 ve IPv6 adreslerini öğrenir
ve sadece **sana gelen** trafiği sayar. Senin internete açtığın bağlantılar
sayılmaz. Her iki yönü de saymak istersen `--all-directions` ekle.

## Kurulum

```bash
git clone https://github.com/nemrebayraktar/flood-detector.git
cd flood-detector
pip install -e ".[live]"
flood-detector demo      # güvenli: simüle saldırılar, root ve ağ gerekmez
```

Demo, yoğun ama sağlıklı bir makineyi simüle eder: web bağlantıları, DNS,
QUIC video akışı, ping. Ardından dört saldırıyı aralarında sessiz dönemlerle
sırayla çalıştırır. Eski komut adı `syn-flood-detector` da çalışmaya devam
ediyor.

| Komut | Ne yapar | Root gerekir mi? |
|---|---|---|
| `demo` | Dört saldırılı simülasyon | hayır |
| `simulate --pcap saldiri.pcap` | Senaryoyu Wireshark'ta açılabilen gerçek bir `.pcap` dosyasına yazar | hayır |
| `replay kayit.pcap` | Herhangi bir `.pcap` / `.pcapng` kaydını analiz eder | hayır |
| `monitor --iface en0` | Gerçek ağ kartını canlı izler | **evet** |

**Deneyler:**

```bash
flood-detector demo --attacks udp                         # sadece bir saldırı
flood-detector demo --attacks syn --attack-rate 120       # yavaş SYN saldırısı: yakalanmaz
flood-detector demo --attacks syn --attack-rate 120 --rate-threshold 60   # eşik düşünce: yakalanır
flood-detector demo --attacks udp --udp-threshold 2000    # eşik çok yüksek: kaçar
flood-detector demo --platform windows                    # Windows kurallarını gör
```

## Canlı izleme (kendi bilgisayarında)

```bash
sudo "$(which flood-detector)" monitor --iface en0 --duration 60
```

Bu komut ağ kartını 60 saniye dinler. `--duration` vermezsen Ctrl+C'ye basana
kadar çalışır. Başlarken bilgisayarının adreslerini yazar, IPv4 adresin en
başta görünmeli (örneğin `192.168.1.34`).

**Ne görmelisin?** Normal bir dizüstünde dışarıdan pek trafik gelmediği için
çoğu satır `[idle]` ya da düşük sayılarla `[clean]` çıkar. Bu doğru davranış.

**Gerçek bir bağlantıyla test:** Sensörün çalıştığı Mac'te ikinci bir
terminalde küçük bir web sunucusu başlat, sonra diğer bilgisayarından ona bağlan:

```bash
python3 -m http.server 8000      # Mac gelen bağlantılara izin isterse "İzin Ver"
ipconfig getifaddr en0           # Mac'in yerel IP adresi
```

Windows'ta PowerShell'de (`IP` yerine Mac'in adresini yaz):

```powershell
1..100 | % { curl.exe -s -o NUL http://IP:8000/ }
ping -n 20 IP
```

Sensör `[clean]` satırlarında gelen SYN'leri (%0 yarı-açık) ve pingleri
gösterir. Gerçek bağlantılar doğru şekilde "sağlıklı" değerlendirilir.

Saatler bilgisayarının yerel saatiyle, UTC farkıyla gösterilir:
`20:46:11 (UTC+03:00)`. Oran sütunlarında `–` görürsen o pencerede
değerlendirme için yeterli paket (20'den az) yok demektir.

- `sudo: command not found` hatası alırsan (conda ya da sanal ortam)
  komutu yukarıdaki gibi `"$(which flood-detector)"` ile çalıştır.
- Ağ kartının adını öğrenmek için Mac'te `route -n get default | grep interface`,
  Linux'ta `ip route | grep default` komutunu çalıştır.

## Telegram alarmı kurulumu (5 dakika)

Her saldırı için iki mesaj gelir: biri başlarken, biri biterken.

1. Telegram'da **@BotFather**'ı aç, `/newbot` yaz ve adımları izle. Sana
   `123456789:AA...` gibi bir **bot token** verecek.
2. Yeni botunla bir sohbet aç ve ona herhangi bir mesaj gönder.
3. Tarayıcıda `https://api.telegram.org/bot<TOKEN>/getUpdates` adresini aç.
   Cevapta `"chat":{"id":123456789` kısmındaki sayı senin **chat id**'n.
4. Güvenli demoyla test et:

   ```bash
   export FD_TELEGRAM_TOKEN="123456789:AA..."
   export FD_TELEGRAM_CHAT_ID="123456789"
   flood-detector demo --telegram
   ```

   Telefonuna her saldırı türü için 🔴 "detected" ve 🟢 "ended" mesajları gelir,
   toplam 8 mesaj. Tek bir saldırıyla denemek için `--attacks syn` ekle.

> Token bir şifre gibidir. Koda yazma, GitHub'a yükleme. Sadece ortam
> değişkeninde ya da servisin `env` dosyasında tut. (v0.2'deki `SFD_TELEGRAM_*`
> adları da hâlâ çalışıyor.)

## Gerçek sisteme kurulum

- **Kurulum rehberi** (Linux/macOS servisi, Windows, Telegram, SIEM): [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- **Test rehberi** (simülasyondan izole sanal makine labına 4 seviye): [docs/LAB.md](docs/LAB.md)

```bash
sudo ./deploy/install-linux.sh    # Linux sunucu: systemd servisi olarak kurar
sudo ./deploy/install-macos.sh    # macOS: launchd servisi olarak kurar
```

## Önlem kuralları

| | Linux (otomatik) | macOS (üretilir) | Windows (üretilir) |
|---|---|---|---|
| **SYN flood** | yeni SYN'lere hız sınırı | bağlantı hızını aşan kaynakları blokla | en saldırgan IP'yi blokla |
| **UDP flood** | **yeni** UDP akışlarına hız sınırı | en saldırgan IP'yi blokla | en saldırgan IP'yi blokla |
| **ICMP flood** | pinglere hız sınırı | pingleri blokla | pingleri blokla |
| **Amplification** | DNS/NTP/... portlarından gelen **yeni** UDP'yi düşür | bu portlardan gelen UDP'yi blokla | en saldırgan IP'yi blokla |

"Yeni" kelimesi önemli. Güvenlik duvarı, senin başlattığın trafiğin
cevaplarını tanır. Bu yüzden DNS cevapları, video ve oyun trafiği akmaya devam
eder, sadece kimsenin istemediği paketler düşer. Dedektördeki istenmiş /
istenmemiş fikrinin güvenlik duvarındaki karşılığı bu.

## Lisans

MIT. **Geliştiren:** Necdet Emre Bayraktar
