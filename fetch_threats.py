import os
import re
import csv
import io
import ipaddress
import requests
from datetime import datetime, timezone
from collections import defaultdict

OUTPUT_IP = "threat_ip.txt"
OUTPUT_DOMAIN = "threat_domain.txt"
OUTPUT_URL = "threat_url.txt"
OUTPUT_HASH = "threat_hash.txt"
OUTPUT_AI_FRAMEWORK = "AI_FRAMEWORK_BLOCK.txt"
ai_agent_count = 0

WHITELIST_IPS = {"127.0.0.1", "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"}
WHITELIST_DOMAINS = {
    "google.com", "cloudflare.com", "microsoft.com", 
    "apple.com", "github.com", "amazon.com", "siberguvenlik.gov.tr", 
    "usom.gov.tr", "linkedin.com", "githubusercontent.com", "cdn.jsdelivr.net"
}

ip_sources = defaultdict(set)
domain_sources = defaultdict(set)
url_sources = defaultdict(set)
hash_sources = defaultdict(set)

ips = set()
domains = set()
urls = set()
hashes = set()

def sanitize_threat_data(text):
    """
    GitHub Push Protection / Secret Scanning engeline takılan
    AWS Access Key ve Secret Key desenlerini temizler.
    """
    if not text:
        return text
    # AWS Access Key ID
    text = re.sub(r'AKIA[0-9A-Z]{16}', 'AWS_KEY_REMOVED', text)
    # AWS Secret Access Key
    text = re.sub(r'(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])', 'AWS_SECRET_REMOVED', text)
    return text

def is_valid_ip(ip):
    if not ip or ip in WHITELIST_IPS:
        return False
    parts = ip.split('.')
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False

def is_valid_domain(domain):
    if not domain:
        return False
    domain = domain.lower().strip()
    if domain in WHITELIST_DOMAINS or domain.endswith(tuple("." + d for d in WHITELIST_DOMAINS)):
        return False
    pattern = r"^(?!-)[a-z0-9-]{1,63}(?<!-)\.(?:[a-z0-9-]{1,63}(?<!-)\.)*[a-z]{2,}$"
    return bool(re.match(pattern, domain))

def add_ip(ip, source):
    if is_valid_ip(ip):
        ips.add(ip)
        ip_sources[ip].add(source)

def add_domain(domain, source):
    domain = sanitize_threat_data(domain) # Secret Filtresi
    if is_valid_domain(domain):
        domains.add(domain)
        domain_sources[domain].add(source)

def add_url(url, source):
    url = sanitize_threat_data(url) # Secret Filtresi
    if url and url.startswith("http"):
        urls.add(url)
        url_sources[url].add(source)
        match = re.findall(r'https?://([^/]+)', url)
        if match:
            add_domain(match[0], f"{source} (Extracted)")

def add_hash(h, source):
    if h:
        h = h.strip().lower()
        if len(h) in (32, 40, 64) and all(c in "0123456789abcdef" for c in h):
            hashes.add(h)
            hash_sources[h].add(source)

def extract_hashes_from_text(text, source_name):
    potential_hashes = re.findall(r'\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b', text)
    for h in potential_hashes:
        add_hash(h, source_name)

def process_misp_json(data, source_name):
    if isinstance(data, dict):
        events = data.values() if "Attribute" not in data and "event" not in data else [data]
        for ev in events:
            attr_list = []
            if isinstance(ev, dict):
                if "Attribute" in ev:
                    attr_list = ev["Attribute"]
                elif "Event" in ev and "Attribute" in ev["Event"]:
                    attr_list = ev["Event"]["Attribute"]
            
            for attr in attr_list:
                val = attr.get("value")
                t = attr.get("type", "")
                if not val:
                    continue
                if t in ("ip-src", "ip-dst", "ip-dst|port", "ip-src|port"):
                    add_ip(val.split("|")[0], source_name)
                elif t in ("domain", "hostname", "domain|ip"):
                    add_domain(val.split("|")[0], source_name)
                elif t in ("url", "uri"):
                    add_url(val, source_name)
                elif t in ("md5", "sha1", "sha256") or "hash" in t:
                    add_hash(val, source_name)

def fetch_feeds():
    print("[*] Tüm servislerden IP, Domain, URL ve Hash verileri toplanıyor...")

    sources = [
        ("USOM URL List", "https://www.usom.gov.tr/url-list.txt", "txt_url"),
        ("URLHaus", "https://urlhaus.abuse.ch/downloads/text/", "txt_url"),
        ("ThreatFox IOC List", "https://threatfox.abuse.ch/downloads/ioc_list/", "threatfox_csv"),
        ("MalwareBazaar Recent", "https://bazaar.abuse.ch/export/txt/recent/", "txt_hash"),
        ("Feodo Tracker", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "txt_ip"),
        ("SSLBL", "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt", "txt_ip"),
        ("Spamhaus DROP", "https://www.spamhaus.org/drop/drop.txt", "txt_ip"),
        ("Spamhaus EDROP", "https://www.spamhaus.org/drop/edrop.txt", "txt_ip"),
        ("Spamhaus DBL", "https://www.spamhaus.org/drop/domaindrop.txt", "txt_domain"),
        ("PhishTank", "http://data.phishtank.com/data/online-valid.csv", "phishtank_csv"),
        ("OpenPhish", "https://openphish.com/feed.txt", "txt_url"),
        ("Emerging Threats", "https://rules.emergingthreats.net/blockrules/emerging-compromised-ips.txt", "txt_ip"),
        ("FireHOL Level1", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", "txt_ip"),
        ("Blocklist.de", "https://www.blocklist.de/downloads/export-ips_all.txt", "txt_ip"),
        ("Binary Defense", "https://www.binarydefense.com/banlist.txt", "txt_ip"),
        ("CINSSCORE", "https://cinsscore.com/list/ci-badguys.txt", "txt_ip"),
        ("DShield", "https://www.dshield.org/block.txt", "txt_ip"),
        ("IPsum", "https://raw.githubusercontent.com/zoneh/IPsum/master/ipsum.txt", "txt_ip"),
        ("Tor Exit Nodes", "https://check.torproject.org/torbulkexitlist", "txt_ip"),
        ("MISP Botvrij IP", "https://www.botvrij.eu/data/ioc/ip-dst.txt", "txt_ip"),
        ("MISP Botvrij Domain", "https://www.botvrij.eu/data/ioc/domain.txt", "txt_domain"),
        ("MISP Botvrij URL", "https://www.botvrij.eu/data/ioc/url.txt", "txt_url"),
        ("MISP Botvrij Hash", "https://www.botvrij.eu/data/ioc/hashes.txt", "txt_hash"),
        ("MISP CIRCL OSINT Hashes", "https://www.circl.lu/doc/misp/feed-osint/hashes.csv", "txt_hash"),
    ]

    for source_name, url, method in sources:
        try:
            headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) CyberSecurityEngine/8.0'}
            resp = requests.get(url, headers=headers, timeout=30)
            if resp.status_code != 200:
                continue

            content = resp.text
            extract_hashes_from_text(content, f"{source_name} (Scan)")

            if method == "txt_ip":
                for line in content.splitlines():
                    line = line.strip()
                    if line and not line.startswith(("#", ";", "//")):
                        add_ip(line.split()[0], source_name)
            elif method == "txt_domain":
                for line in content.splitlines():
                    line = line.strip()
                    if line and not line.startswith(("#", ";", "//")):
                        add_domain(line.split()[0], source_name)
            elif method == "txt_url":
                for line in content.splitlines():
                    line = line.strip()
                    if line and not line.startswith(("#", ";", "//")):
                        add_url(line.split()[0], source_name)
            elif method == "txt_hash":
                for line in content.splitlines():
                    line = line.strip()
                    if line and not line.startswith(("#", ";", "//")):
                        parts = line.split(',')
                        val = parts[0].strip('"').strip()
                        add_hash(val, source_name)
            elif method == "threatfox_csv":
                for line in content.splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        cols = line.split('"')
                        for col in cols:
                            col_clean = col.strip()
                            if len(col_clean) in (32, 40, 64):
                                add_hash(col_clean, source_name)
            elif method == "phishtank_csv":
                f = io.StringIO(content)
                reader = csv.DictReader(f)
                for row in reader:
                    if row.get('url'):
                        add_url(row['url'], source_name)
            elif method == "misp_json":
                process_misp_json(resp.json(), source_name)

            print(f"[+] Başarılı ({source_name}): {url}")
        except Exception as e:
            print(f"[-] Hata ({source_name}): {e}")


def fetch_ai_framework_blocklist():
    global ai_agent_count
    """
    ThreatDefence agentic-attack-detections IOC CSV kaynağından
    ARTEX, PentAGI ve CyberStrikeAI ile ilişkilendirilmiş IPv4
    göstergelerini toplar.

    Yalnızca:
      - type=ipv4
      - confidence=medium/high
      - review_by tarihi geçmemiş
      - framework alanında hedef frameworklerden biri bulunan
    kayıtlar alınır.
    """
    source_url = (
        "https://raw.githubusercontent.com/ThreatDefence/"
        "agentic-attack-detections/main/iocs/indicators.csv"
    )
    target_frameworks = {"artex", "pentagi", "cyberstrikeai"}
    framework_ips = set()
    today = datetime.now(timezone.utc).date()

    print("[*] ARTEX / PentAGI / CyberStrikeAI IP göstergeleri alınıyor...")

    try:
        headers = {
            "User-Agent": "SOC-feeds/1.0",
            "Accept": "text/csv,text/plain,*/*",
        }
        response = requests.get(source_url, headers=headers, timeout=45)
        response.raise_for_status()

        reader = csv.DictReader(io.StringIO(response.text))
        required_columns = {"type", "value", "confidence", "review_by", "framework"}
        if not reader.fieldnames or not required_columns.issubset(set(reader.fieldnames)):
            raise ValueError(
                "Kaynak CSV beklenen sütunları içermiyor: "
                + ", ".join(sorted(required_columns))
            )

        for row in reader:
            if (row.get("type") or "").strip().lower() != "ipv4":
                continue

            confidence = (row.get("confidence") or "").strip().lower()
            if confidence not in {"medium", "high"}:
                continue

            framework_tokens = set(
                re.findall(r"[a-z0-9]+", (row.get("framework") or "").lower())
            )
            if not (framework_tokens & target_frameworks):
                continue

            # Kaynağın review_by tarihi dolu ve henüz geçerli olmalı.
            review_by = (row.get("review_by") or "").strip()
            if not review_by:
                continue
            try:
                if datetime.strptime(review_by, "%Y-%m-%d").date() < today:
                    continue
            except ValueError:
                continue

            value = (row.get("value") or "").strip()
            try:
                parsed_ip = ipaddress.ip_address(value)
            except ValueError:
                continue

            if parsed_ip.version != 4 or not parsed_ip.is_global:
                continue
            if str(parsed_ip) in WHITELIST_IPS:
                continue

            framework_ips.add(str(parsed_ip))

        # Sophos için: yalnızca bir IPv4 adresi / satır; yorum veya başlık yok.
        ai_agent_count = len(framework_ips)
        with open(OUTPUT_AI_FRAMEWORK, "w", encoding="utf-8", newline="\n") as f:
            for ip in sorted(framework_ips, key=lambda x: int(ipaddress.ip_address(x))):
                f.write(ip + "\n")

        print(
            f"[+] AI_FRAMEWORK_BLOCK hazır: {len(framework_ips)} IPv4 "
            f"(kaynak: ThreatDefence IOC CSV)"
        )
    except Exception as e:
        # Kaynak geçici olarak erişilemezse var olan dosyayı boşaltma;
        # mevcut son başarılı feed korunur.
        print(f"[-] AI framework kaynağı alınamadı: {e}")
        if not os.path.exists(OUTPUT_AI_FRAMEWORK):
            open(OUTPUT_AI_FRAMEWORK, "w", encoding="utf-8").close()


def fetch_threatdefence_exposure_blocklist():
    """
    ThreatDefence exposure/consoles.csv içindeki TÜM benzersiz, global IPv4
    adreslerini alır. Framework, honeypot, port veya last_seen filtresi YOKTUR.
    Kaynağın tüm IP'leri AI_EXPOSURE_BLOCK.txt dosyasına yazılır; ayrıca mevcut
    AI_FRAMEWORK_BLOCK.txt ile birleştirilerek tek Sophos feed'i oluşturulur.
    """
    source_url = (
        "https://raw.githubusercontent.com/ThreatDefence/"
        "agentic-attack-detections/main/exposure/consoles.csv"
    )
    exposure_ips = set()
    print("[*] ThreatDefence Exposure: CSV'deki TÜM IP adresleri alınıyor...")
    try:
        headers = {
            "User-Agent": "SOC-feeds/2.0 (+https://github.com/kennybayram/SOC-feeds)",
            "Accept": "text/csv,text/plain,*/*",
        }
        response = requests.get(source_url, headers=headers, timeout=90)
        response.raise_for_status()
        response.encoding = response.apparent_encoding or "utf-8"
        reader = csv.DictReader(io.StringIO(response.text))
        if not reader.fieldnames or "address" not in reader.fieldnames:
            raise ValueError("Exposure CSV içinde 'address' sütunu bulunamadı")

        rows_seen = 0
        for row in reader:
            rows_seen += 1
            raw_ip = (row.get("address") or "").strip()
            try:
                parsed = ipaddress.ip_address(raw_ip)
            except ValueError:
                continue
            # Kullanıcının talebi: CSV'de bulunan TÜM geçerli IPv4 adresleri.
            # Framework, port, ülke, last_seen, honeypot, whitelist veya is_global
            # filtresi uygulanmaz. Aynı IP farklı portlarda geçse de bir kez yazılır.
            if parsed.version == 4:
                exposure_ips.add(str(parsed))

        if not exposure_ips:
            raise ValueError("CSV indirildi ancak geçerli global IPv4 bulunamadı; eski feed korunuyor")

        def ip_sort(value):
            return int(ipaddress.ip_address(value))

        with open("AI_EXPOSURE_BLOCK.txt", "w", encoding="utf-8", newline="\n") as f:
            for ip in sorted(exposure_ips, key=ip_sort):
                f.write(ip + "\n")

        # Önceki AI IOC feed'indeki IP'leri koru; exposure IP'lerinin tamamını ekle.
        combined = set(exposure_ips)
        if os.path.exists(OUTPUT_AI_FRAMEWORK):
            with open(OUTPUT_AI_FRAMEWORK, "r", encoding="utf-8") as f:
                for line in f:
                    candidate = line.strip().split()[0] if line.strip() else ""
                    try:
                        parsed = ipaddress.ip_address(candidate)
                    except ValueError:
                        continue
                    if parsed.version == 4 and parsed.is_global:
                        combined.add(str(parsed))

        with open(OUTPUT_AI_FRAMEWORK, "w", encoding="utf-8", newline="\n") as f:
            for ip in sorted(combined, key=ip_sort):
                f.write(ip + "\n")

        print(f"[+] ThreatDefence Exposure başarılı: {rows_seen} CSV satırı, {len(exposure_ips)} benzersiz IPv4")
        print(f"[+] AI_FRAMEWORK_BLOCK toplam: {len(combined)} benzersiz IPv4 (Exposure + mevcut AI IOC)")
    except Exception as e:
        print(f"[-] ThreatDefence Exposure alınamadı; mevcut AI_FRAMEWORK_BLOCK korunuyor: {e}")
        if not os.path.exists("AI_EXPOSURE_BLOCK.txt"):
            open("AI_EXPOSURE_BLOCK.txt", "w", encoding="utf-8").close()


def update_readme_stats():
    readme_path = "README.md"
    if not os.path.exists(readme_path):
        print("[-] README.md bulunamadı, istatistik güncellenemedi.")
        return

    print("[*] README.md canlı istatistikleri güncelleniyor...")
    
    with open(readme_path, "r", encoding="utf-8") as f:
        content = f.read()

    def count_feed_records(filename):
        """Count non-empty, non-comment records in a generated feed file."""
        try:
            with open(filename, "r", encoding="utf-8") as feed_file:
                return sum(
                    1 for line in feed_file
                    if line.strip() and not line.lstrip().startswith("#")
                )
        except OSError:
            return 0

    ai_exposure_count = count_feed_records("AI_EXPOSURE_BLOCK.txt")
    stats_block = (
        f"\n\n> **Live Statistics:** 🌐 IP: `{len(ips):,}` | 🗂️ Domain: `{len(domains):,}` "
        f"| 🔗 URL: `{len(urls):,}` | 🔑 Hash: `{len(hashes):,}` "
        f"| 🤖 AI Agent IOC: `{ai_agent_count:,}` | 🧠 AI Exposure: `{ai_exposure_count:,}`"
    )

    content = re.sub(r"\n\n> \*\*Live Statistics:\*\*[^\n]*", "", content)
    content = content.replace("# SOC-FEEDS", f"# SOC-FEEDS{stats_block}")

    with open(readme_path, "w", encoding="utf-8") as f:
        f.write(content)
    print("[✓] README.md istatistikleri başarıyla işlendi.")

def save_outputs():
    print("[*] Tüm veriler işleniyor ve çıktı dosyaları yazılıyor...")
    utc_now = datetime.now(timezone.utc).isoformat()

    def write_feed_file(filename, data_set, source_dict):
        with open(filename, "w", encoding="utf-8") as f:
            f.write(f"# ==========================================================\n")
            f.write(f"# SOC-FEEDS INTELLIGENCE REPORT\n")
            f.write(f"# Last Updated: {utc_now} UTC\n")
            f.write(f"# Total Records: {len(data_set)}\n")
            f.write(f"# ==========================================================\n\n")
            
            for item in sorted(data_set):
                sources = ", ".join(sorted(source_dict[item])) if item in source_dict else "Source-Unknown"
                f.write(f"{item}  # Sources: [{sources}]\n")
            
            f.flush()
            os.fsync(f.fileno())

    write_feed_file(OUTPUT_IP, ips, ip_sources)
    write_feed_file(OUTPUT_DOMAIN, domains, domain_sources)
    write_feed_file(OUTPUT_URL, urls, url_sources)
    write_feed_file(OUTPUT_HASH, hashes, hash_sources)

    update_readme_stats()

    print(f"[✓] Tamamlandı -> IP: {len(ips)}, Domain: {len(domains)}, URL: {len(urls)}, Hash: {len(hashes)}")

if __name__ == "__main__":
    fetch_feeds()
    fetch_ai_framework_blocklist()
    fetch_threatdefence_exposure_blocklist()
    save_outputs()
