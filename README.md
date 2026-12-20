<p align="center">
  <img src="internal/web/static/logo.png" alt="Diyojen Network Hile Tespit Logo" width="128" />
</p>

<h1 align="center">Diyojen Network Hile Tespit</h1>

<p align="center">
  <strong>Minecraft 1.21.11 (Fabric / Forge / NeoForge)</strong> için açık kaynaklı, salt-okunur (read-only), tek tuşla çalışan 3 fazlı AAC / Screenshare Hile Kontrol Tarayıcısı.
</p>

---

## ✨ Özellikler

* **5 Katmanlı JAR Bytecode & Mixin Motoru:** Dosya adı `optifine.jar` veya `sodium.jar` yapılsa bile RAM üzerinde `.class` (`0xCAFEBABE`) Constant Pool, Mixin hedefleri, `fabric.mod.json` / `neoforge.mods.toml` / `mods.toml`, `<clinit>` XOR şifre çözücüleri, Obfuscation entropisi ve **Jar-in-Jar (`META-INF/jars/`, `META-INF/jarjar/`)** yapısını analiz eder.
* **Minecraft 1.21.11 Tam Uyumluluk:** Hem **Fabric Intermediary** (`class_636`, `class_2824`, `class_2828`, `method_5871`, `method_55754`) hem **NeoForge / Forge Mojmap** (`MultiPlayerGameMode`, `Entity.getPickRadius`, `entityInteractionRange`, `ServerboundInteractPacket`) sınıflarını eşzamanlı tanır.
* **Taklit (Impersonation) & Sıfır Yanlış Alarm Koruması:** Resmi `Sodium`, `Lithium`, `Iris`, `Krypton (astei)`, `EntityCulling`, `ModMenu` gibi modların paket bütünlüğünü doğrular; taklit ghost client'ları anında yakalar, temiz modlarda yanlış alarm üretmez. İsteğe bağlı çevrimiçi **Modrinth SHA-1 doğrulaması** içerir.
* **3 Fazlı Tam Kontrol (Everything + Process Hacker + BrowsingHistoryView Tek Ekranda):**
  * **Faz 1:** Otomatik tüm launcher keşfi (`.minecraft`, PrismLauncher, MultiMC, Modrinth App, CurseForge, Lunar, Badlion, Feather, TLauncher), paralel disk taraması, `.png`/`.dat`/`.tmp` gizli JAR (Magic Byte `PK\x03\x04`) tespiti, XRay Resource Pack taraması, unutulmuş hile config klasörleri, `mods/` zaman anomalisi ve Windows **NTFS USN Journal** (son 24 saatte silinen/yeniden adlandırılan `.jar` ve hile `.exe` kayıtları).
  * **Faz 2:** Çalışan `javaw.exe` komut satırı (`--gameDir`, `-javaagent:`, `-agentlib:`, JDWP), enjekte edilmiş şüpheli `.dll` modülleri ve `latest.log` Mixin kayıtları.
  * **Faz 3:** Windows **Prefetch (`.pf`)**, **BAM Registry**, **Geri Dönüşüm Kutusu (`$I*`)**, **Recent** ve yalnızca `.jar` indirmeleri ile bilinen hile alan adlarına bakan gizlilik odaklı tarayıcı geçmişi taraması.
* **Sürükle-Bırak "Hile JAR'ı Tanıt" Aracı:** Yeni veya özel (private) bir hile `.jar` dosyasını hiç çalıştırmadan sürükleyip bırakın; SHA-256, Java paket yolu, Mod ID ve Mixin imzaları otomatik çıkarılıp sisteme kaydedilsin.
* **Tek Tık Raporlama:** Logolu standalone HTML rapor, JSON çıktı ve Discord Webhook gönderimi.

---

## 🚀 Kullanım

### Masaüstü Uygulaması (Önerilen)
`DiyojenNetwork-HileTespit-windows-amd64.exe` dosyasına çift tıklayın *(NTFS USN Journal, Prefetch ve BAM için Yönetici olarak çalıştır önerilir)* ve **"Taramayı Başlat"** butonuna basın.

### Komut Satırı (CLI)
```bash
# 3 fazlı tam tarama + HTML/JSON rapor
./DiyojenNetwork-HileTespit-linux-amd64 --cli --html rapor.html --json rapor.json

# Tek JAR 5 katmanlı analiz
./DiyojenNetwork-HileTespit-linux-amd64 --scan-jar /yol/supheli.jar

# Yeni bir hile JAR'ından statik imza çıkarıp kaydet (çalıştırmaz!)
./DiyojenNetwork-HileTespit-linux-amd64 --extract-rule /yol/yeni_hile.jar --rule-name "OzelHile"
```

---

## 🛠️ Kaynak Koddan Derleme

Go 1.24+ kurulu herhangi bir sistemde sıfır dış bağımlılıkla derlenir:

```bash
# Tüm testleri çalıştır (gerçek derlenmiş Java 21 bytecode testleri dahil)
go test -v ./...

# Windows 64-bit tek .exe derle (gömülü Diyojen Network ikonu ile!)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/DiyojenNetwork-HileTespit-windows-amd64.exe ./cmd/jarsentinel

# Linux 64-bit derle
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/DiyojenNetwork-HileTespit-linux-amd64 ./cmd/jarsentinel
```

---

## 🔒 Güvenlik & Şeffaflık

* **Diyojen Network Hile Tespit** tamamen **salt-okunurdur (read-only)** — hiçbir dosyayı silmez, değiştirmez ve taranan `.jar` dosyalarını çalıştırmaz.
* GitHub Releases üzerindeki ikili dosyalar `.github/workflows/release.yml` ile otomatik ve `SHA256SUMS.txt` doğrulamalı olarak derlenir.
