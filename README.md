# Discord Sorunsuz Giriş

Windows'ta Discord'a erişmek için çekirdek sürücüsü kullanmayan, yönetici izni
istemeyen küçük bir yerel proxy. Tek dosya, yalnızca Python standart kütüphanesi.

[English summary below](#english)

## Neden var?

GoodbyeDPI gibi araçlar `WinDivert` adlı bir ağ sürücüsüne dayanır. Bazı
antivirüsler (örneğin Kaspersky) bu sürücüyü riskli araç olarak işaretler ya da
çalışmasını engeller. Bu proje aynı işi sürücü olmadan, yalnızca Discord'un
kendi trafiği için yapmayı dener.

## Nasıl çalışır?

1. `127.0.0.1:8881` üzerinde yerel bir proxy açar (HTTP CONNECT ve SOCKS5).
2. Alan adlarını şifreli DNS (DNS-over-HTTPS; Cloudflare, yedek olarak Google)
   ile çözer.
3. TLS bağlantısının ilk paketini (ClientHello) engelleme sisteminin site adını
   okuyamayacağı biçimde gönderir.
4. Açılışta altı gönderme yöntemini (`tcp`, `multi`, `disorder`, `oob`,
   `record`, `none`) dener ve Discord'a ulaşan ilkini kendisi seçer.

Proxy yalnızca kendi bilgisayarınızdan (`127.0.0.1`) bağlantı kabul eder ve
yalnızca onu kullanan programların trafiğine dokunur.

## Gereksinimler

- Windows 10 veya 11
- Python 3.8 veya üstü (python.org)
- Kurulu Discord masaüstü uygulaması

## Kullanım

1. Bu depoyu indirin ve bir klasöre çıkarın.
2. `Discord-Baslat.cmd` dosyasına çift tıklayın. Yönetici izni gerekmez.
3. Proxy pencere açmadan başlar ve sağ altta, saatin yanındaki bildirim
   alanında kalkan biçimli bir simge olarak durur. Yaklaşık 12 saniye sonra
   Discord açılır.
4. Kapatmak için simgeye tıklayıp **Çıkış** seçin. Aynı menüden kayıt dosyasını
   da açabilirsiniz.

Simgeyi değiştirmek için `discord_proxy.py` dosyasının yanına `simge.ico`
adında bir simge dosyası koyun; yoksa Windows'un kalkan simgesi kullanılır.

Windows yeni simgeleri çoğu zaman gizli simgeler bölümüne (saatin solundaki
`^` oku) koyar; simgeyi oradan görev çubuğuna sürükleyebilirsiniz.

Başlatıcı, açık olan Discord'u kapatıp yeniden açar; çünkü arka planda çalışan
bir Discord proxy ayarını almaz.

## Sorun giderme

Proxy her adımı yanındaki `proxy.log` dosyasına yazar. Açılıştaki `DENEME`
satırları hangi yöntemin hangi adreste çalıştığını gösterir:

- `SECILEN YONTEM: ...` satırı varsa proxy çalışan bir yöntem bulmuştur.
- `SONUC: hicbir yontem Discord'a ulasamadi` satırı varsa, hattınızdaki
  engelleme bu aracın yapabildiklerinden daha güçlüdür.
- `example.com` denemeleri de başarısızsa sorun engelleme değil, Python'ın
  internete çıkamamasıdır (güvenlik duvarı ya da antivirüs).

## Bilinen sınırlar

- **Tek bir internet hattında denendi.** O hatta yalnızca `multi` yöntemi işe
  yaradı. Başka servis sağlayıcılarda farklı bir yöntem tutabilir ya da hiçbiri
  tutmayabilir.
- **Sesli sohbet doğrulanmadı.** Ses trafiği (UDP) proxy'den geçmez.
- **Kalıcı değildir.** Servis sağlayıcılar engelleme yöntemini değiştirirse
  araç çalışmayı bırakabilir.
- **VPN değildir.** Trafiğinizi şifrelemez, IP adresinizi gizlemez.
- DNS sorgularınız Cloudflare'e (1.1.1.1) ya da Google'a (8.8.8.8) gider.

## Sorumluluk

Bu yazılım olduğu gibi, hiçbir garanti olmadan sunulur. Bulunduğunuz ülkenin
yasalarına uygun kullanmak sizin sorumluluğunuzdadır. Proje Discord Inc. ile
bağlantılı değildir.

## Lisans

MIT. Ayrıntılar için `LICENSE` dosyasına bakın.

---

## English

A small local proxy that helps the Discord desktop app connect on networks that
block it by inspecting the TLS server name. It needs no kernel driver and no
administrator rights: one Python file, standard library only.

**How it works:** it listens on `127.0.0.1:8881` (HTTP CONNECT and SOCKS5),
resolves names over DNS-over-HTTPS, and sends the TLS ClientHello in a way the
filter cannot read. On startup it probes six sending strategies and picks the
first one that reaches Discord.

**Usage:** install Python 3.8+ on Windows, then double-click
`Discord-Baslat.cmd`. It restarts Discord through the proxy, which runs
without a window as a system tray icon (click it for the exit menu). Diagnostics are
written to `proxy.log`.

**Limits:** tested on a single ISP line, where only the `multi` strategy worked.
Voice chat is unverified. It is not a VPN. No warranty; you are responsible for
lawful use. Not affiliated with Discord Inc.

License: MIT.
