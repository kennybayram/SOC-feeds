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


def atomic_write_ip_feed(filename, addresses):
    """Write a plain Sophos-compatible IPv4 list atomically."""
    ordered = sorted(
        addresses,
        key=lambda value: int(ipaddress.ip_address(value))
    )
    tmp_path = filename + ".tmp"
    with open(tmp_path, "w", encoding="utf-8", newline="\n") as feed:
        for address in ordered:
            feed.write(address + "\n")
        feed.flush()
        os.fsync(feed.fileno())
    os.replace(tmp_path, filename)


def fetch_ai_framework_blocklist():
    """
    Build AI_FRAMEWORK_BLOCK.txt only from reviewed ThreatDefence IOC records.
    Exposure console addresses are deliberately kept in their own feed.
    """
    source_url = (
        "https://raw.githubusercontent.com/ThreatDefence/"
        "agentic-attack-detections/main/iocs/indicators.csv"
    )
    target_frameworks = {"artex", "pentagi", "cyberstrikeai"}
    framework_ips = set()
    today = datetime.now(timezone.utc).date()

    print("[*] ARTEX / PentAGI / CyberStrikeAI IOC göstergeleri alınıyor...")

    try:
        headers = {
            "User-Agent": "SOC-feeds/2.1 (+https://github.com/kennybayram/SOC-feeds)",
            "Accept": "text/csv,text/plain,*/*",
            "Cache-Control": "no-cache",
        }
        response = requests.get(source_url, headers=headers, timeout=(15, 60))
        response.raise_for_status()
        response.encoding = "utf-8-sig"
        reader = csv.DictReader(io.StringIO(response.text))

        if not reader.fieldnames:
            raise ValueError("IOC CSV başlığı bulunamadı")

        # Strip a possible UTF-8 BOM/whitespace from CSV column names.
        reader.fieldnames = [name.strip().lstrip("\ufeff") for name in reader.fieldnames]
        required_columns = {"type", "value", "confidence", "review_by", "framework"}
        if not required_columns.issubset(set(reader.fieldnames)):
            raise ValueError(
                "Kaynak CSV beklenen sütunları içermiyor: "
                + ", ".join(sorted(required_columns))
            )

        rows_seen = 0
        for row in reader:
            rows_seen += 1
            if (row.get("type") or "").strip().lower() != "ipv4":
                continue

            if (row.get("confidence") or "").strip().lower() not in {"medium", "high"}:
                continue

            framework_tokens = set(
                re.findall(r"[a-z0-9]+", (row.get("framework") or "").lower())
            )
            if not (framework_tokens & target_frameworks):
                continue

            review_by = (row.get("review_by") or "").strip()
            if not review_by:
                continue
            try:
                review_date = datetime.strptime(review_by[:10], "%Y-%m-%d").date()
            except ValueError:
                continue
            if review_date < today:
                continue

            try:
                parsed_ip = ipaddress.ip_address((row.get("value") or "").strip())
            except ValueError:
                continue

            if parsed_ip.version != 4 or not parsed_ip.is_global:
                continue
            if str(parsed_ip) in WHITELIST_IPS:
                continue
            framework_ips.add(str(parsed_ip))

        # A successful HTTP response with zero matching records is not trusted:
        # preserve the last known-good feed instead of publishing an empty list.
        if not framework_ips:
            raise ValueError(
                f"CSV okundu ({rows_seen} satır) ancak geçerli eşleşen IPv4 bulunamadı; "
                "son başarılı feed korunuyor"
            )

        atomic_write_ip_feed(OUTPUT_AI_FRAMEWORK, framework_ips)
        print(
            f"[+] AI_FRAMEWORK_BLOCK güncellendi: {len(framework_ips)} benzersiz IPv4 "
            f"(CSV satırı: {rows_seen}; kaynak: ThreatDefence IOC)"
        )
    except Exception as exc:
        print(f"[-] AI framework kaynağı alınamadı; son başarılı dosya korunuyor: {exc}")
        if not os.path.exists(OUTPUT_AI_FRAMEWORK):
            print("[-] Henüz son başarılı AI_FRAMEWORK_BLOCK.txt bulunmuyor.")


def fetch_threatdefence_exposure_blocklist():
    """
    Build AI_EXPOSURE_BLOCK.txt from the ThreatDefence exposure snapshot.
    These are exposed console addresses, NOT confirmed malicious IPs.
    They are intentionally not merged into AI_FRAMEWORK_BLOCK.txt.
    """
    source_url = (
        "https://raw.githubusercontent.com/ThreatDefence/"
        "agentic-attack-detections/main/exposure/consoles.csv"
    )
    exposure_ips = set()
    print("[*] ThreatDefence Exposure snapshot indiriliyor...")

    try:
        headers = {
            "User-Agent": "SOC-feeds/2.1 (+https://github.com/kennybayram/SOC-feeds)",
            "Accept": "text/csv,text/plain,*/*",
            "Cache-Control": "no-cache",
        }
        response = requests.get(source_url, headers=headers, timeout=(15, 90))
        response.raise_for_status()
        response.encoding = "utf-8-sig"
        reader = csv.DictReader(io.StringIO(response.text))

        if not reader.fieldnames:
            raise ValueError("Exposure CSV başlığı bulunamadı")
        reader.fieldnames = [name.strip().lstrip("\ufeff") for name in reader.fieldnames]
        if not {"address", "framework", "honeypot"}.issubset(reader.fieldnames):
            raise ValueError(
                "Exposure CSV içinde address/framework/honeypot sütunları eksik; bulunan sütunlar: "
                + ", ".join(reader.fieldnames)
            )

        rows_seen = 0
        for row in reader:
            rows_seen += 1
            if (row.get("honeypot") or "").strip():
                continue
            raw_ip = (row.get("address") or "").strip()
            try:
                parsed_ip = ipaddress.ip_address(raw_ip)
            except ValueError:
                continue
            if parsed_ip.version == 4:
                exposure_ips.add(str(parsed_ip))

        if not exposure_ips:
            raise ValueError(
                f"CSV indirildi ({rows_seen} satır) ancak geçerli IPv4 bulunamadı; "
                "son başarılı feed korunuyor"
            )

        atomic_write_ip_feed("AI_EXPOSURE_BLOCK.txt", exposure_ips)
        print(
            f"[+] AI_EXPOSURE_BLOCK güncellendi: {len(exposure_ips)} benzersiz IPv4 "
            f"(CSV satırı: {rows_seen})"
        )
        print(
            "[!] NOT: Exposure adresleri internete açık konsollardır; tek başına "
            "zararlı olduklarını kanıtlamaz. Otomatik bloklama öncesi doğrulayın."
        )
    except Exception as exc:
        print(f"[-] Exposure kaynağı alınamadı; son başarılı dosya korunuyor: {exc}")
        if not os.path.exists("AI_EXPOSURE_BLOCK.txt"):
            print("[-] Henüz son başarılı AI_EXPOSURE_BLOCK.txt bulunmuyor.")


def build_block_txt():
    """
    block.txt = kaynaklardaki tüm IPv4'ler (honeypot, monitor, düşük güven,
    süresi geçmiş kayıtlar dahil). Yalnızca özel ağ ve WHITELIST_IPS hariç.
    Defensive Networks verisi: CC BY-NC 4.0, kaynak belirtilmeli, satılamaz.
    """
    td = "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/"
    block = set()

    def add(value):
        try:
            net = ipaddress.ip_network(value.strip(), strict=False)
        except ValueError:
            return
        if net.version != 4:
            return
        if net.prefixlen < 16:
            print(f"[!] Çok geniş aralık atlandı: {net}")
            return
        for ip in net:
            if ip.is_global and str(ip) not in WHITELIST_IPS:
                block.add(str(ip))

    def add_text(text):
        for line in text.splitlines():
            line = line.split("#")[0]
            for found in re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\d.])", line):
                add(found)

    def get(url):
        response = requests.get(url, timeout=(15, 90), headers={"User-Agent": "SOC-feeds"})
        response.raise_for_status()
        return response

    def load(label, text):
        before = len(block)
        add_text(text)
        print(f"[+] {label}: {len(block) - before} yeni IP")

    try:
        # ThreatDefence: tüm açık konsollar (honeypot dahil)
        rows = csv.DictReader(io.StringIO(get(td + "exposure/consoles.csv").text.lstrip("\ufeff")))
        load("consoles.csv", "\n".join(r.get("address") or "" for r in rows))

        # ThreatDefence: tüm IP göstergeleri
        rows = csv.DictReader(io.StringIO(get(td + "iocs/indicators.csv").text.lstrip("\ufeff")))
        load("indicators.csv", "\n".join(
            r.get("value") or "" for r in rows
            if (r.get("type") or "").strip().lower().startswith("ip")))

        load("feeds/ipv4.txt", get(td + "feeds/ipv4.txt").text)

        # Defensive Networks: firewall/ klasöründeki tüm IP listeleri
        listing = get("https://api.github.com/repos/Defensive-Networks/"
                      "ARTEX_IOC_FEED/contents/firewall").json()
        ip_files = [f for f in listing
                    if f["type"] == "file" and "ip" in f["name"].lower()]
        if not ip_files:
            raise ValueError("firewall/ içinde IP dosyası bulunamadı")
        for item in ip_files:
            load(item["name"], get(item["download_url"]).text)
    except Exception as exc:
        print(f"[-] Kaynak alınamadı; block.txt değiştirilmedi: {exc}")
        return

    if not block:
        print("[-] Hiç IP bulunamadı; block.txt değiştirilmedi")
        return
    atomic_write_ip_feed("block.txt", block)
    print(f"[✓] block.txt yazıldı: {len(block)} benzersiz IPv4")


def count_ip_feed_entries(filename):
    """Count valid IPv4 entries in a plain IP feed (ignore blanks/comments)."""
    if not os.path.exists(filename):
        return 0
    count = 0
    with open(filename, "r", encoding="utf-8") as feed:
        for line in feed:
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            try:
                parsed = ipaddress.ip_address(value)
            except ValueError:
                continue
            if parsed.version == 4:
                count += 1
    return count


def update_readme_stats():
    readme_path = "README.md"
    if not os.path.exists(readme_path):
        print("[-] README.md bulunamadı, istatistik güncellenemedi.")
        return

    print("[*] README.md canlı istatistikleri güncelleniyor...")
    with open(readme_path, "r", encoding="utf-8") as f:
        content = f.read()

    ai_framework_count = count_ip_feed_entries(OUTPUT_AI_FRAMEWORK)
    ai_exposure_count = count_ip_feed_entries("AI_EXPOSURE_BLOCK.txt")
    stats_block = (
        f"> **Live Statistics:** 🌐 IP: `{len(ips):,}` | "
        f"🗂️ Domain: `{len(domains):,}` | 🔗 URL: `{len(urls):,}` | "
        f"🔑 Hash: `{len(hashes):,}` | 🤖 AI Agent IOC: `{ai_framework_count:,}` | "
        f"🧠 AI Exposure: `{ai_exposure_count:,}`"
    )

    # Replace only the statistics line; do not remove the remainder of README.
    content, replacements = re.subn(
        r"(?m)^> \*\*Live Statistics:\*\*.*$",
        stats_block,
        content,
        count=1,
    )
    if replacements == 0:
        content = content.replace("# SOC-FEEDS", "# SOC-FEEDS\n\n" + stats_block, 1)

    with open(readme_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    print(
        "[✓] README.md sayaçları güncellendi: "
        f"AI Agent IOC={ai_framework_count}, AI Exposure={ai_exposure_count}"
    )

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
    build_block_txt()
    save_outputs()
