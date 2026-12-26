# Log Bekçisi
![Kontrol](https://github.com/demirilknurr1/log-bekcisi/actions/workflows/kontrol.yml/badge.svg)

SSH giriş loglarında şüpheli hareketleri bulan ve her bulguyu ISO/IEC 27001:2022 Ek A kontrolleriyle eşleştiren Python aracı.

## Çalıştırma

Python 3.8 veya üzeri yeterlidir, ek paket gerekmez.

```
python log_bekcisi.py ornek_auth.log --yil 2026
python -m unittest -v
```

Uyarılar ekrana yazılır ve `uyarilar.db` dosyasına kaydedilir. Örnek log kurgusaldır.

## Panel

```
python -m pip install -r requirements.txt
python log_bekcisi.py ornek_auth.log --yil 2026
python kullanici_ekle.py
python panel.py
```

Tarayıcıda http://127.0.0.1:5000 adresini aç. Panele parolayla girilir, parolalar scrypt hash olarak saklanır. Panel yalnızca yerel kullanım içindir.

![Log Bekçisi paneli](panel.png)

## Kurallar

| Kural | Koşul | Önem | ISO 27001:2022 |
|---|---|---|---|
| Kaba kuvvet | Aynı IP'den 5 dakikada en az 5 başarısız giriş | Yüksek | 8.5, 8.16 |
| Saldırı sonrası giriş | Kaba kuvvetten sonraki 10 dakikada aynı IP'den başarılı giriş | Kritik | 5.25, 8.16 |
| Mesai dışı giriş | Hafta sonu veya 08:00-19:00 dışında başarılı giriş | Orta | 5.15, 8.16 |
| Yavaş saldırı | Aynı IP'den 24 saatte en az 6 başarısız giriş, 1 saatten uzun süreye yayılmış | Yüksek | 8.5, 8.16 |
| Çoklu kullanıcı | Aynı IP'den 10 dakikada en az 4 farklı kullanıcı adıyla başarısız giriş | Yüksek | 8.5, 8.16 |

## Risk analizi

Senaryo: 50 çalışanlı kurgusal bir e-ticaret şirketinin, müşteri verisi tutan ve SSH ile yönetilen sunucusu.

Skor = olasılık × etki (1-5). 1-7 düşük, 8-14 orta, 15-25 yüksek.

| Risk | Olasılık | Etki | Skor | Önlem | ISO 27001:2022 | Aracın katkısı |
|---|---|---|---|---|---|---|
| Zayıf parola yüzünden sunucuya girilmesi | 4 | 5 | 20 | Anahtarla giriş, çok faktörlü doğrulama | 8.5 | Kaba kuvvet ve yavaş saldırıları tespit eder |
| İnternete açık SSH'a VPN veya proxy arkasından erişilmesi | 4 | 5 | 20 | Yalnızca şirket VPN'i veya izinli IP'ler | 5.15, 8.20 | Kısmi: IP'nin VPN olup olmadığını bilmez |
| Eski çalışanın açık kalan hesabıyla veri sızdırması | 3 | 5 | 15 | Aynı gün hesap ve anahtar iptali, düzenli erişim gözden geçirmesi | 5.18, 6.5 | Kısmi: yalnızca mesai dışı girişi yakalar |

## Bilinen sınırlar

- Farklı IP'lerden yapılan dağıtık saldırıları yakalamaz.
- Mesai saatleri sabittir, resmi tatilleri bilmez.
- Panelin giriş ekranında deneme sınırı ve çok faktörlü doğrulama yoktur.
- 24 saatte 6'dan az deneme yapan çok yavaş saldırıları yakalamaz.

## Yol haritası

- [x] Yavaş saldırı kuralı
- [x] Risk analizi tablosu
- [x] Flask paneli
- [ ] E-posta veya Telegram bildirimi
- [x] GitHub Actions ile test ve Bandit taraması
