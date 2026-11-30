# SOC-FEEDS

> **Feed güncelleme sıklığı:** GitHub Actions her 5 dakikada bir çalışır.
>
> [![Son commit](https://img.shields.io/github/last-commit/kennybayram/SOC-feeds?label=son%20g%C3%BCncelleme)](https://github.com/kennybayram/SOC-feeds/commits/main/)
> [![Actions durumu](https://img.shields.io/github/actions/workflow/status/kennybayram/SOC-feeds/main.yml?branch=main&label=feed%20g%C3%BCncelleme)](https://github.com/kennybayram/SOC-feeds/actions/workflows/main.yml)

## 📊 Feed Dosyaları

Aşağıdaki bağlantılar depodaki güncel TXT dosyalarını açar. IP feed'lerinde her satır bir kayıt/adres olacak şekilde tutulur; `AI_EXPOSURE_BLOCK.txt` ve `AI_FRAMEWORK_BLOCK.txt` mükerrer IP'leri tekilleştirir.

| TXT dosyası | İçerik | Dosyayı aç |
|---|---|---|
| `threat_ip.txt` | Birleştirilmiş tehdit IP listesi | [Görüntüle](threat_ip.txt) |
| `AI_EXPOSURE_BLOCK.txt` | ThreatDefence Exposure kaynağındaki benzersiz IPv4 adresleri | [Görüntüle](AI_EXPOSURE_BLOCK.txt) |
| `AI_FRAMEWORK_BLOCK.txt` | AI framework IOC ve Exposure IPv4 birleşimi | [Görüntüle](AI_FRAMEWORK_BLOCK.txt) |
| `threat_domain.txt` | Zararlı domain listesi | [Görüntüle](threat_domain.txt) |
| `threat_url.txt` | Zararlı URL listesi | [Görüntüle](threat_url.txt) |
| `threat_hash.txt` | Zararlı dosya hash listesi | [Görüntüle](threat_hash.txt) |

**Kayıt sayısı ve güncellik:** Her TXT bağlantısını açtığında GitHub dosyanın mevcut sürümünü ve satır numaralarını gösterir. Sayfanın üstündeki **Son güncelleme** rozeti depoya yapılan son başarılı commit zamanını gösterir; bu zaman yalnızca feed dosyaları değiştiğinde ilerler.

> **Önemli teknik not:** Sadece `README.md` kullanarak TXT dosyalarının satır/IP sayılarını otomatik hesaplatmak mümkün değildir; Markdown kendi başına dosya okuyup sayım yapamaz. Bu nedenle burada yanıltıcı veya sabit sayılar gösterilmiyor. README'de her dosyanın IP sayısının otomatik görünmesi için GitHub Actions iş akışına ayrıca sayım ve README güncelleme adımı eklenmelidir.

## 🛡️ Real-Time Open-Source Threat Intelligence & IoC Aggregator

<p align="center">
  <b>[ 🇹🇷 Türkçe | 🇬🇧 English | 🇩🇪 Deutsch | 🇳🇱 Nederlands | 🇫🇷 Français | 🇮🇹 Italiano | 🇳🇴 Norsk | 🇸🇪 Svenska | 🇫🇮 Suomi ]</b>
</p>

---

## 🇹🇷 Türkçe

### 📌 Kurumsal Genel Bakış
**SOC-feeds**, kritik ağ altyapılarını, Güvenlik Operasyon Merkezlerini (SOC) ve kurumsal çevre güvenliğini korumak amacıyla tasarlanmış otomatik bir **Tehdit İstihbaratı (Threat Intelligence)** toplama ve derleme motorudur. Sistem; dünya çapındaki güvenilir, açık kaynaklı ve resmi istihbarat kaynaklarından zararlı IP adreslerini, etki alanlarını (domain), URL'leri ve zararlı yazılım hash değerlerini periyodik olarak derler, temizler, mükerrer kayıtları ayıklar ve dinamik olarak güncel tutar.

#### 🔌 Entegrasyon ve Kullanım Alanları
* **Güvenlik Duvarları (Next-Gen Firewalls):** Palo Alto, Fortinet, Check Point, Cisco ASA/FTD sistemlerinde IP ve Domain bazlı otomatik bloklama (External Dynamic Lists).
* **SIEM & SOAR Platformları:** Wazuh, Zabbix, Splunk, Elastic Stack, Microsoft Sentinel üzerinde log korelasyonu ve tehdit avcılığı (Threat Hunting).
* **E-Posta Güvenlik Ağ Geçitleri (SEG):** Phishing ve zararlı URL/domain tespiti.

#### 🔗 Veri Kaynakları (Threat Intelligence Feeds)
Sistem aşağıdaki resmi ve küresel güvenlik kaynaklarından anlık veri çekmektedir:
* **USOM URL List:** Türkiye Ulusal Siber Olaylara Müdahale Merkezi zararlı bağlantı listesi.
* **MISP Intelligence Feeds:** Botvrij.eu ve CIRCL OSINT MISP tehdit paylaşım ağları.
* **Abuse.ch Ecosystem:** URLHaus, ThreatFox, MalwareBazaar, Feodo Tracker, SSLBL.
* **Spamhaus Project:** DROP & EDROP, DBL (Domain Block List).
* **PhishTank & OpenPhish:** Doğrulanmış oltalama (phishing) URL ve site veritabanı.
* **Emerging Threats & FireHOL:** Kompromize edilmiş, saldırı amaçlı kullanılan IP blok setleri (Level 1).
* **Blocklist.de, DShield & CINSSCORE:** Küresel honeypot ve güvenlik sensörü verileri.
* **Tor Project:** Anonimleştirme ve saldırı çıkış düğümü (Exit Node) IP listeleri.

---

## 🇬🇧 English

### 📌 Corporate Overview
**SOC-feeds** is an automated Threat Intelligence aggregation and compilation engine engineered to safeguard critical network infrastructures, Security Operations Centers (SOCs), and corporate perimeters. The system continuously compiles, sanitizes, deduplicates, and maintains malicious IP addresses, domains, URLs, and malware hash values from trusted global open-source and official intelligence sources.

#### 🔌 Integration & Use Cases
* **Next-Gen Firewalls (NGFW):** Automated IP and domain blocking via External Dynamic Lists for platforms such as Palo Alto, Fortinet, Check Point, and Cisco.
* **SIEM & SOAR Platforms:** Log correlation and threat hunting capabilities across Wazuh, Zabbix, Splunk, Elastic Stack, and Microsoft Sentinel.
* **Email Security Gateways (SEG):** Advanced detection and blocking of phishing and malicious URLs/domains.

#### 🔗 Threat Intelligence Feeds
The platform aggregates data from premier global and official security feeds, including USOM, MISP Feeds (Botvrij/CIRCL OSINT), Abuse.ch, Spamhaus DROP/EDROP/DBL, PhishTank, OpenPhish, FireHOL, DShield, Tor Exit Nodes, and multi-source reputation lists.

---

## 🇩🇪 Deutsch

### 📌 Unternehmensübersicht
**SOC-feeds** ist eine automatisierte Threat-Intelligence-Aggregations- und Kompilierungs-Engine, die entwickelt wurde, um kritische Netzwerkinfrastrukturen, Security Operations Center (SOC) und Unternehmensperimeter zu schützen. Das System sammelt, bereinigt und aktualisiert kontinuierlich bösartige IP-Adressen, Domains, URLs und Malware-Hashes aus vertrauenswürdigen globalen Open-Source-Quellen.

#### 🔌 Integration und Anwendungsbereiche
* **Next-Gen Firewalls (NGFW):** Automatisierte Blockierung über External Dynamic Lists für Palo Alto, Fortinet, Check Point und Cisco.
* **SIEM- und SOAR-Plattformen:** Log-Korrelation und Threat Hunting in Wazuh, Zabbix, Splunk, Elastic Stack und Microsoft Sentinel.
* **E-Mail-Sicherheits-Gateways (SEG):** Präzise Erkennung von Phishing und schädlichen URLs.

#### 🔗 Bedrohungsinformations-Feeds
Das System aggregiert Echtzeitdaten von führenden globalen und offiziellen Sicherheitsquellen, darunter USOM, MISP Feeds, Abuse.ch, Spamhaus, PhishTank, OpenPhish, FireHOL, DShield und Tor Exit Nodes.

---

## 🇳🇱 Nederlands

### 📌 Bedrijfsoverzicht
**SOC-feeds** is een geautomatiseerde Threat Intelligence-aggregatie- en compilatie-engine die is ontworpen om kritieke netwerkinfrastructuren, Security Operations Centers (SOC's) en bedrijfsperimeters te beschermen. Het systeem verzamelt, schoont op, ontdubbelt en onderhoudt schadelijke IP-adressen, domeinen, URL's en malware-hashes op basis van betrouwbare wereldwijde bronnen.

#### 🔌 Integratie en Toepassingen
* **Next-Gen Firewalls (NGFW):** Geautomatiseerde IP- en domeinblokkering via External Dynamic Lists voor systemen zoals Palo Alto, Fortinet, Check Point en Cisco.
* **SIEM- & SOAR-platforms:** Logcorrelatie en threat hunting op Wazuh, Zabbix, Splunk, Elastic Stack en Microsoft Sentinel.
* **E-mailbeveiligingsgateways (SEG):** Geavanceerde detectie van phishing en schadelijke URL's.

#### 🔗 Threat Intelligence Feeds
Het platform aggregeert realtime data van toonaangevende wereldwijde bronnen, waaronder USOM, MISP Feeds, Abuse.ch, Spamhaus, PhishTank, OpenPhish, FireHOL, DShield en Tor Exit Nodes.

---

## 🇫🇷 Français

### 📌 Aperçu de l'Entreprise
**SOC-feeds** est un moteur automatisé de regroupement et de compilation de renseignements sur les menaces (Threat Intelligence), conçu pour protéger les infrastructures réseau critiques, les Centres d'Opérations de Sécurité (SOC) et les périmètres d'entreprise. Le système collecte, nettoie, déduplique et met à jour en continu les adresses IP malveillantes, les domaines, les URL et les hachages de logiciels malveillants.

#### 🔌 Intégration et Cas d'Utilisation
* **Pare-feu de Nouvelle Génération (NGFW) :** Blocage automatisé des IP et domaines via des listes dynamiques externes (Palo Alto, Fortinet, Check Point, Cisco).
* **Plateformes SIEM et SOAR :** Corrélation des journaux et chasse aux menaces sur Wazuh, Zabbix, Splunk, Elastic Stack et Microsoft Sentinel.
* **Passerelles de Sécurité E-mail (SEG) :** Détection proactive des hameçonnages et des URL malveillantes.

#### 🔗 Flux de Renseignements sur les Menaces
Le système intègre des données en temps réel provenant de sources mondiales telles que l'USOM, MISP Feeds, Abuse.ch, Spamhaus, PhishTank, OpenPhish, FireHOL, DShield et les nœuds de sortie Tor.

---

## 🇮🇹 Italiano

### 📌 Panoramica Aziendale
**SOC-feeds** è un motore automatizzato di aggregazione e compilazione di Threat Intelligence progettato per proteggere infrastrutture di rete critiche, Security Operations Center (SOC) e perimetri aziendali. Il sistema raccoglie, pulisce, de-duplica e aggiorna continuamente indirizzi IP dannosi, domini, URL e hash di malware da fonti affidabili.

#### 🔌 Integrazione e Casi d'Uso
* **Firewall di Nuova Generazione (NGFW):** Blocco automatizzato di IP e domini tramite External Dynamic Lists per Palo Alto, Fortinet, Check Point e Cisco.
* **Piattaforme SIEM e SOAR:** Correlazione dei log e threat hunting su Wazuh, Zabbix, Splunk, Elastic Stack e Microsoft Sentinel.
* **Email Security Gateway (SEG):** Rilevamento avanzato di phishing e URL dannosi.

#### 🔗 Feed di Threat Intelligence
La piattaforma aggrega dati in tempo reale da fonti di sicurezza globali e ufficiali tra cui USOM, MISP Feeds, Abuse.ch, Spamhaus, PhishTank, OpenPhish, FireHOL, DShield e nodi di uscita Tor.

---

## 🇳🇴 Norsk

### 📌 Bedriftsoversikt
**SOC-feeds** er en automatisert trusselefterretningsmotor (Threat Intelligence) utformet for å beskytte kritiske nettverksinfrastrukturer, Security Operations Centers (SOC) og bedriftsperimetere. Systemet samler inn, renser, dupliserer og vedlikeholder ondsinnede IP-adresser, domener, URL-er og skadelig programvare-hasher i sanntid.

#### 🔌 Integrasjon og Bruksområder
* **Next-Gen Firewalls (NGFW):** Automatisert IP- og domeneblokkering via External Dynamic Lists for Palo Alto, Fortinet, Check Point og Cisco.
* **SIEM- og SOAR-plattformer:** Loggkorrelasjon og trusseljakt (Threat Hunting) på tvers av Wazuh, Zabbix, Splunk, Elastic Stack og Microsoft Sentinel.
* **E-postsikkerhetsgatewayer (SEG):** Avansert deteksjon av phishing og skadelige URL-er.

#### 🔗 Trusselefterretningsstrømmer
Plattformen samler inn data fra ledende globale og offisielle sikkerhetskilder, inkludert USOM, MISP Feeds, Abuse.ch, Spamhaus, PhishTank, OpenPhish, FireHOL, DShield og Tor Exit Nodes.

---

## 🇸🇪 Svenska

### 📌 Företagsöversikt
**SOC-feeds** är en automatiserad motor för sammanställning och aggregering av hotintelligence (Threat Intelligence) utformad för att skydda kritiska nätverksinfrastrukturer, Security Operations Centers (SOC) och företagsperimeter. Systemet samlar in, rensar, deduplicerar och underhåller skadliga IP-adresser, domäner, URL:er och skadlig programvara.

#### 🔌 Integration och Användningsområden
* **Next-Gen Firewalls (NGFW):** Automatisk IP- och domänblockering via externa dynamiska listor för Palo Alto, Fortinet, Check Point och Cisco.
* **SIEM- och SOAR-plattformar:** Loggkorrelation och hotsökning (Threat Hunting) över Wazuh, Zabbix, Splunk, Elastic Stack och Microsoft Sentinel.
* **E-postsäkerhetsgateways (SEG):** Avancerad detektering av nätfiske och skadliga webbadresser.

#### 🔗 Hotintelligenstjänster
Plattformen aggregerar data i realtid från ledande globala och officiella säkerhetskällor, inklusive USOM, MISP Feeds, Abuse.ch, Spamhaus, PhishTank, OpenPhish, FireHOL, DShield och Tor Exit Nodes.

---

## 🇫🇮 Suomi

### 📌 Yrityskatsaus
**SOC-feeds** on automatisoitu uhkatiedon (Threat Intelligence) keräys- ja koostamismoottori, joka on suunniteltu suojaamaan kriittisiä verkkoinfrastruktuureja, tietoturvakeskuksia (SOC) ja yritysympäristöjä. Järjestelmä kerää, puhdistaa, poistaa kaksoiskappaleet ja ylläpitää haitallisia IP-osoitteita, verkkotunnuksia, URL-osoitteita ja haittaohjelmien tiivisteitä reaaliajassa.

#### 🔌 Integraatio ja Käyttökohteet
* **Next-Gen Firewalls (NGFW):** Automaattinen IP- ja verkkotunnusten esto External Dynamic List -listojen kautta Palo Alto-, Fortinet-, Check Point- ja Cisco-järjestelmeissä.
* **SIEM- & SOAR-alustat:** Lokien korrelaatio ja uhkojen metsästys (Threat Hunting) Wazuh-, Zabbix-, Splunk-, Elastic Stack- ja Microsoft Sentinel -alustoilla.
* **Sähköpostin tietoturvayhdyskäytävät (SEG):** Phishing- ja haitallisten URL-osoitteiden edistynyt tunnistus.

#### 🔗 Uhkatietosyötteet
Alusta kokoaa reaaliaikaista dataa johtavista globaaleista ja virallisista tietoturvalähteistä, mukaan lukien USOM, MISP Feeds, Abuse.ch, Spamhaus, PhishTank, OpenPhish, FireHOL, DShield ja Tor Exit Nodes.

---

## 👨‍💻 Developer & Project Lead
* **Created by:** Kenan Bayram
* **Professional Profile:** [LinkedIn - Kenan Bayram](https://www.linkedin.com/in/kennybayram)

---
*Not: Güncelleme rozeti GitHub deposundaki son commit zamanını gösterir; dosya sayımları için ayrıca otomatik README üretim adımı gerekir.*

---

## AI_FRAMEWORK_BLOCK (Sophos IPv4 Feed)

`AI_FRAMEWORK_BLOCK.txt` is generated automatically by `fetch_threats.py` from the public
ThreatDefence `agentic-attack-detections` IOC CSV:

`https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/iocs/indicators.csv`

The collector includes only records where:
- `type` is `ipv4`;
- `confidence` is `medium` or `high`;
- `framework` contains `artex`, `pentagi`, or `cyberstrikeai`;
- `review_by` is present and has not expired;
- the value is a globally routable IPv4 address.

The output contains one IPv4 address per line, without comments or metadata, for use as a
Sophos IPv4 third-party threat feed:

`https://raw.githubusercontent.com/kennybayram/SOC-feeds/main/AI_FRAMEWORK_BLOCK.txt`

The existing `threat_ip.txt`, `threat_domain.txt`, `threat_url.txt`, and `threat_hash.txt`
generation remains unchanged.

**Source note:** This integration uses the public ThreatDefence CSV. SOCRadar and Shadowserver
are not silently treated as active sources: their machine-readable exports/reports must be
provided and their exact formats integrated separately. The SOCRadar information page alone
is not a verified feed endpoint, and Shadowserver report access may require an authorized account.


## ThreatDefence Exposure IP Engelleme Feed'i

`fetch_threats.py`, ThreatDefence `exposure/consoles.csv` kaynağındaki `address` sütununu her çalışmada indirir. Geçerli IPv4 adresleri için framework, port, ülke, `last_seen`, `honeypot`, whitelist veya global-routability filtresi uygulanmaz. Aynı IP farklı portlarda tekrar ederse tek satıra indirilir.

- `AI_EXPOSURE_BLOCK.txt`: Exposure CSV'sindeki tüm benzersiz geçerli IPv4 adresleri (Sophos IP feed formatı: satır başına tek IP).
- `AI_FRAMEWORK_BLOCK.txt`: Exposure IP'leri ile mevcut AI framework IOC IP'lerinin birleşimi.
- GitHub Actions: 5 dakikada bir otomatik güncelleme ve manuel `workflow_dispatch`; güncellenen tüm dosyaları `git add -A` ile commit eder.

Kaynak: https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/exposure/consoles.csv

Not: Bu feed, kaynağın Exposure olarak işaretlediği tüm IP'leri engeller. Kaynakta yer alan adresler hizmetlerin internete açık uçlarıdır; tamamının zararlı olduğu anlamına gelmez. Bu listenin tamamını Sophos'ta engellemek erişim kesintilerine neden olabilir.
