import hashlib
import ipaddress
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from ai_pivot_policy import (
    CA_AND_CERT_DOMAINS,
    CERT_SUPPORT_HOST_TERMS,
    CERT_SUPPORT_PATH_RE,
    PLACEHOLDER_RE,
    PUBLIC_RESOLVERS,
    REPORTING_AND_SANDBOX_DOMAINS,
    SHARED_PLATFORM_DOMAINS,
)
from intel_query import is_domain, is_hash, is_ip, is_url, normalize_domain, normalize_ip, normalize_url


HASH_RE = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{96}\b|\b[a-fA-F0-9]{128}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}\b")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

ACTOR_KEYS = {"actor", "actors", "adversary", "adversaries", "threat_actor", "threat_actors", "apt", "group", "groups"}
MALWARE_KEYS = {"malware", "malware_family", "malware_families", "family", "families", "signature", "suggested_threat_label"}
REPORT_KEYS = {"pulse", "pulses", "report", "reports", "article", "articles", "title", "name"}
# Địa chỉ dịch vụ của CHÍNH nguồn (trang tra cứu, máy chủ RDAP, trang máy chủ trên Shodan): không bao giờ là chỉ báo của vụ việc nên các bước quét văn bản tự do bỏ qua.
PROVIDER_ENDPOINT_KEYS = frozenset({"service_url", "host_url", "rdap_server"})


def normalize_case_findings(context: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    root = _root(context)
    out = {"observations": [], "claims": [], "relationships": []}
    findings = context.get("findings") if isinstance(context, dict) else {}
    if isinstance(findings, dict):
        for source, value in findings.items():
            normalized = normalize_provider(str(source), value, root=root)
            _merge(out, normalized)
    for source, value in _provider_like_top_level(context):
        normalized = normalize_provider(source, value, root=root)
        _merge(out, normalized)
    return _dedupe(out)


def normalize_provider(source: str, data: Any, root: Optional[Dict[str, str]] = None) -> Dict[str, List[Dict[str, Any]]]:
    source = str(source or "source").strip() or "source"
    root = root or {}
    out = {"observations": [], "claims": [], "relationships": []}
    lowered = source.lower()
    structured = _STRUCTURED_NORMALIZERS.get(re.sub(r"[^a-z0-9]+", "", lowered))
    if structured is not None:
        structured(source, data, root, out)
        return _dedupe(out)
    _extract_artifacts(data, source, out)
    if lowered in {"alienvault", "alienvault_otx", "otx"}:
        _normalize_otx(source, data, root, out)
    elif lowered in {"threatfox"}:
        _normalize_threatfox(source, data, root, out)
    elif lowered in {"malwarebazaar"}:
        _normalize_malwarebazaar(source, data, root, out)
    elif lowered in {"virustotal", "vt"}:
        _normalize_virustotal(source, data, root, out)
    elif lowered in {"urlhaus"}:
        _normalize_urlhaus(source, data, root, out)
    elif lowered in {"triage", "triage_sandbox"}:
        _normalize_sandbox(source, data, root, out)
    elif lowered in {"hybrid-analysis", "hybrid_analysis"}:
        _normalize_sandbox(source, data, root, out)
    elif lowered in {"urlscan", "urlscan.io"}:
        _normalize_urlscan(source, data, root, out)
    elif lowered in {"abuseipdb"}:
        _normalize_abuseipdb(source, data, root, out)
    elif lowered in {"greynoise"}:
        _normalize_greynoise(source, data, root, out)
    elif lowered in {"shodan", "censys", "fofa", "validin", "silentpush", "driftnet"}:
        _normalize_infra(source, data, root, out)
    elif lowered in {"pulsedive"}:
        _normalize_pulsedive(source, data, root, out)
    elif lowered in {"malware_news", "cti_articles", "cti_mentions", "rss_intel", "orkl", "cb"}:
        _normalize_reporting(source, data, root, out)
    elif lowered in {"binary_lab", "omni_idb", "omniidb"}:
        _normalize_binary_lab(source, data, root, out)
    _normalize_generic_claims(source, data, root, out)
    _normalize_embedded_relationships(source, data, root, out)
    return _dedupe(out)


def _normalize_virustotal(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    attrs = _first_dict(data, ["attributes"]) or (data if isinstance(data, dict) else {})
    stats = attrs.get("last_analysis_stats") if isinstance(attrs.get("last_analysis_stats"), dict) else attrs.get("stats") if isinstance(attrs.get("stats"), dict) else {}
    if stats:
        malicious = _int(stats.get("malicious")) + _int(stats.get("suspicious"))
        total = sum(_int(v) for v in stats.values())
        if total:
            _add_observation(out, "detection_summary", f"{malicious}/{total}", source, f"VirusTotal reports {malicious}/{total} engines as malicious or suspicious.", "provider_summary", stats)
    classification = _first_dict(attrs, ["popular_threat_classification"])
    if classification:
        label = _clean(classification.get("suggested_threat_label"))
        if label:
            _add_claim(out, "malware", label, source, f"VirusTotal popular threat classification suggests {label}.", "external_provider", classification)
        for item in _as_list(classification.get("popular_threat_name")):
            value = _clean(item.get("value") if isinstance(item, dict) else item)
            if value:
                _add_claim(out, "malware", value, source, f"VirusTotal names malware/tool context {value}.", "external_provider", item)
    
    for h_type in ("md5", "sha1", "sha256", "vhash", "tlsh"):
        h_val = _clean(attrs.get(h_type))
        if h_val:
            _add_observation(out, "hash", h_val, source, f"VirusTotal reports {h_type.upper()} {h_val}.", "provider_metadata", h_val)
    
    pe_info = attrs.get("pe_info")
    if isinstance(pe_info, dict):
        imphash = _clean(pe_info.get("imphash"))
        if imphash:
            _add_observation(out, "hash", imphash, source, f"VirusTotal reports imphash {imphash}.", "provider_metadata", imphash)
        rich_hash = _clean(pe_info.get("rich_pe_header_hash"))
        if rich_hash:
            _add_observation(out, "hash", rich_hash, source, f"VirusTotal reports Rich PE header hash {rich_hash}.", "provider_metadata", rich_hash)

    cert = attrs.get("last_https_certificate")
    if isinstance(cert, dict):
        thumbprint = _clean(cert.get("thumbprint") or (cert.get("cert_signature") or {}).get("thumbprint"))
        if thumbprint:
            _add_observation(out, "certificate_fingerprint", thumbprint, source, f"VirusTotal observed certificate {thumbprint}.", "provider_metadata", cert)
    
    rels = data.get("relationships")
    if isinstance(rels, dict):
        for rel_type, rel_data in rels.items():
            if not isinstance(rel_data, dict):
                continue
            r_data = rel_data.get("data")
            if not isinstance(r_data, list):
                if isinstance(r_data, dict):
                    r_data = [r_data]
                else:
                    continue
            for item in r_data[:50]:
                if not isinstance(item, dict):
                    continue
                t_type = _clean(item.get("type"))
                t_id = _clean(item.get("id"))
                if t_type and t_id:
                    _add_relation(out, root, rel_type, {"type": t_type, "value": t_id}, source, item)
                    if t_type in ("domain", "ip", "url", "file"):
                        obs_type = "hash" if t_type == "file" else t_type
                        _add_observation(out, obs_type, t_id, source, f"VirusTotal relationship {rel_type} -> {t_id}.", "sandbox_behavior", item)

def _normalize_otx(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    normalized = _first_dict(data, ["normalized"]) or {}
    pulses = normalized.get("pulses") if isinstance(normalized, dict) else None
    if not isinstance(pulses, list):
        pulses = _find_lists_by_key(data, {"pulses", "pulse_info"})[:1]
        pulses = pulses[0] if pulses and isinstance(pulses[0], list) else []
    for pulse in pulses[:25]:
        if not isinstance(pulse, dict):
            continue
        title = _clean(pulse.get("name") or pulse.get("title"))
        if title:
            _add_claim(out, "report", title, source, f"AlienVault OTX pulse/report references {title}.", "provider_report", pulse)
            _add_relation(out, root, "reported_by", {"type": "report", "value": title}, source, pulse)
        actor = _clean(pulse.get("adversary") or pulse.get("actor"))
        if actor:
            _add_claim(out, "actor", actor, source, f"AlienVault OTX pulse names actor/cluster {actor}.", "external_provider", pulse)
            _add_relation(out, root, "reported_by", {"type": "actor", "value": actor}, source, pulse)
        for fam in _as_list(pulse.get("malware_families") or pulse.get("malware")):
            value = _clean(fam)
            if value:
                _add_claim(out, "malware", value, source, f"AlienVault OTX pulse names malware/tool family {value}.", "external_provider", pulse)
                _add_relation(out, root, "associated_malware_claim", {"type": "malware", "value": value}, source, pulse)
        for ref in _as_list(pulse.get("references")):
            ref_val = _clean(ref)
            if ref_val:
                _add_observation(out, "url", ref_val, source, f"AlienVault OTX pulse references URL {ref_val}.", "provider_report", pulse)
        for ind in _as_list(pulse.get("indicators")):
            if not isinstance(ind, dict):
                continue
            i_val = _clean(ind.get("indicator"))
            i_type = _clean(ind.get("type")).lower()
            if i_val:
                obs_type = "ip" if "ip" in i_type else "domain" if "domain" in i_type else "hash" if "hash" in i_type or "md5" in i_type else "url" if "url" in i_type else i_type
                _add_observation(out, obs_type, i_val, source, f"AlienVault OTX pulse contains {i_type} {i_val}.", "provider_report", ind)
                _add_relation(out, root, "pulse_indicator", {"type": obs_type, "value": i_val}, source, ind)


def _normalize_threatfox(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    for row in _rows(data)[:50]:
        malware = _clean(row.get("malware") or row.get("malware_printable") or row.get("malware_alias"))
        if malware:
            _add_claim(out, "malware", malware, source, f"ThreatFox associates the IOC with malware/tool {malware}.", "curated_ioc", row)
            _add_relation(out, root, "associated_malware_claim", {"type": "malware", "value": malware}, source, row)
        threat_type = _clean(row.get("threat_type"))
        if threat_type:
            _add_observation(out, "threat_type", threat_type, source, f"ThreatFox classifies the IOC as {threat_type}.", "provider_summary", row)
        ioc_value = _clean(row.get("ioc_value") or row.get("ioc"))
        ioc_type = _clean(row.get("ioc_type"))
        if ioc_value:
            obs_type = "ip" if "ip" in ioc_type else "domain" if "domain" in ioc_type else "hash" if "hash" in ioc_type else "url" if "url" in ioc_type else "ioc"
            _add_observation(out, obs_type, ioc_value, source, f"ThreatFox reported IOC {ioc_value}.", "curated_ioc", row)
            _add_relation(out, root, "threatfox_ioc", {"type": obs_type, "value": ioc_value}, source, row)
        for tag in _as_list(row.get("tags"))[:20]:
            value = _clean(tag)
            if value:
                _add_observation(out, "tag", value, source, f"ThreatFox tag: {value}.", "provider_tag", row)


def _normalize_malwarebazaar(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    for row in _rows(data)[:50]:
        signature = _clean(row.get("signature"))
        if signature:
            _add_claim(out, "malware", signature, source, f"MalwareBazaar sample signature is {signature}.", "sample_repository", row)
            _add_relation(out, root, "sample_signature", {"type": "malware", "value": signature}, source, row)
        for tag in _as_list(row.get("tags"))[:20]:
            value = _clean(tag)
            if value:
                _add_observation(out, "tag", value, source, f"MalwareBazaar tag: {value}.", "provider_tag", row)
        for h_type in ("sha256_hash", "md5_hash", "sha1_hash", "sha3_384_hash", "imphash", "tlsh"):
            h_val = _clean(row.get(h_type))
            if h_val:
                h_name = h_type.replace("_hash", "")
                _add_observation(out, "hash", h_val, source, f"MalwareBazaar sample {h_name} is {h_val}.", "sample_repository", h_val)
        delivery = _clean(row.get("delivery_method"))
        if delivery:
            _add_observation(out, "delivery_method", delivery, source, f"MalwareBazaar delivery method: {delivery}.", "sample_repository", delivery)
        filename = _clean(row.get("file_name"))
        if filename:
            _add_observation(out, "filename", filename, source, f"MalwareBazaar filename: {filename}.", "sample_repository", filename)


def _normalize_urlhaus(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    for row in _rows(data)[:50]:
        threat = _clean(row.get("threat"))
        if threat:
            _add_observation(out, "threat_type", threat, source, f"URLhaus classifies URL threat as {threat}.", "curated_url", row)
        malware = _clean(row.get("signature") or row.get("malware"))
        if malware:
            _add_claim(out, "malware", malware, source, f"URLhaus associates payload/malware context {malware}.", "curated_url", row)


def _normalize_sandbox(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    for row in _rows(data)[:60]:
        family = _clean(row.get("family") or row.get("malware_family") or row.get("verdict") or row.get("classification"))
        if family and family.lower() not in {"malicious", "suspicious", "clean", "unknown"}:
            _add_claim(out, "malware", family, source, f"{source} sandbox reports malware/tool family {family}.", "sandbox_behavior", row)
            _add_relation(out, root, "sandbox_family", {"type": "malware", "value": family}, source, row)
        score = _clean(row.get("score") or row.get("threat_score") or row.get("verdict"))
        if score:
            _add_observation(out, "sandbox_verdict", score, source, f"{source} sandbox verdict/score: {score}.", "sandbox_behavior", row)
    for key in ("signatures", "tags", "ttps", "mitre", "network", "processes"):
        for item in _find_lists_by_key(data, {key})[:4]:
            for value in item[:40]:
                if isinstance(value, dict):
                    label = _clean(value.get("name") or value.get("signature") or value.get("technique") or value.get("id"))
                else:
                    label = _clean(value)
                if label:
                    _add_observation(out, "behavior", label, source, f"{source} behavior signal: {label}.", "sandbox_behavior", value)


def _normalize_urlscan(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    for row in _rows(data)[:50]:
        page = row.get("page") if isinstance(row.get("page"), dict) else {}
        task = row.get("task") if isinstance(row.get("task"), dict) else {}
        verdicts = row.get("verdicts") if isinstance(row.get("verdicts"), dict) else {}
        url = _clean(page.get("url") or task.get("url") or row.get("url"))
        if url:
            _add_observation(out, "url", url, source, "URLScan observed a submitted or loaded URL.", "passive_web", row)
            _add_relation(out, root, "loads_url", {"type": "url", "value": url}, source, row)
        domain = _clean(page.get("domain") or row.get("domain"))
        if domain:
            _add_observation(out, "domain", domain, source, "URLScan observed a page domain.", "passive_web", row)
        malicious = verdicts.get("malicious") if isinstance(verdicts, dict) else None
        if malicious is not None:
            _add_observation(out, "web_verdict", "malicious" if malicious else "not_malicious", source, "URLScan verdict was recorded.", "passive_web", verdicts)


def _normalize_abuseipdb(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    normalized = _first_dict(data, ["normalized"]) or (data if isinstance(data, dict) else {})
    score = _clean(normalized.get("abuse_confidence_score") or normalized.get("abuseConfidenceScore"))
    if score:
        _add_observation(out, "reputation_score", score, source, f"AbuseIPDB abuse confidence score is {score}.", "reputation", normalized)
    total = _clean(normalized.get("total_reports") or normalized.get("totalReports"))
    if total:
        _add_observation(out, "report_count", total, source, f"AbuseIPDB reports count is {total}.", "reputation", normalized)


def _normalize_greynoise(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    row = data if isinstance(data, dict) else {}
    classification = _clean(row.get("classification"))
    noise = row.get("noise")
    riot = row.get("riot")
    if classification:
        _add_observation(out, "noise_classification", classification, source, f"GreyNoise classifies the IP as {classification}.", "noise_context", row)
    if noise is not None:
        _add_observation(out, "internet_noise", str(bool(noise)).lower(), source, f"GreyNoise noise={bool(noise)}.", "noise_context", row)
    if riot is not None:
        _add_observation(out, "benign_service", str(bool(riot)).lower(), source, f"GreyNoise RIOT benign service={bool(riot)}.", "noise_context", row)


def _normalize_infra(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    for row in _rows(data)[:80]:
        org = _clean(row.get("org") or row.get("organization") or row.get("asn_name") or row.get("autonomous_system_organization"))
        asn = _clean(row.get("asn") or row.get("autonomous_system_number"))
        if org:
            _add_observation(out, "hosting_org", org, source, f"{source} reports hosting/org context {org}.", "infra_context", row)
        if asn:
            _add_observation(out, "asn", asn, source, f"{source} reports ASN {asn}.", "infra_context", row)
        for port in _as_list(row.get("ports") or row.get("open_ports"))[:30]:
            val = _clean(port)
            if val:
                _add_observation(out, "open_port", val, source, f"{source} reports open port {val}.", "infra_context", row)


def _normalize_pulsedive(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    row = data if isinstance(data, dict) else {}
    risk = _clean(row.get("risk") or row.get("risk_recommended"))
    if risk:
        _add_observation(out, "reputation_score", risk, source, f"Pulsedive risk is {risk}.", "reputation", row)
    threat = _clean(row.get("threat") or row.get("threats"))
    if threat:
        _add_claim(out, "threat", threat, source, f"Pulsedive threat context includes {threat}.", "external_provider", row)


def _normalize_reporting(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    for row in _rows(data)[:80]:
        title = _clean(row.get("title") or row.get("name") or row.get("headline"))
        if title:
            _add_claim(out, "report", title, source, f"{source} references report/article {title}.", "reporting_context", row)
        for key in ("actors", "threat_actors", "actor", "group"):
            for actor in _scalar_values(row.get(key)):
                _add_claim(out, "actor", actor, source, f"{source} reporting mentions actor/cluster {actor}.", "reporting_context", row)
                _add_relation(out, root, "report_mentions_actor", {"type": "actor", "value": actor}, source, row)
        for key in ("malware", "families", "malware_families", "tools"):
            for malware in _scalar_values(row.get(key)):
                _add_claim(out, "malware", malware, source, f"{source} reporting mentions malware/tool {malware}.", "reporting_context", row)
                _add_relation(out, root, "report_mentions_malware", {"type": "malware", "value": malware}, source, row)


def _normalize_binary_lab(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    if not isinstance(data, dict):
        return
    sample = data.get("sample") or {}
    sample_name = _clean(sample.get("name") or sample.get("path"))
    if sample_name:
        _add_observation(out, "filename", sample_name, source, f"Analyzed binary sample: {sample_name}.", "static_analysis", sample)

    meta = data.get("metadata") or {}
    fmt = _clean(meta.get("executable_format") or sample.get("kind"))
    arch = _clean(meta.get("language_id") or meta.get("compiler_spec") or meta.get("architecture"))
    funcs = meta.get("total_functions")
    if fmt or arch:
        detail = f"Binary format: {fmt or 'Native'}" + (f", architecture: {arch}" if arch else "") + (f", {funcs} functions" if funcs else "")
        _add_observation(out, "file_metadata", detail, source, detail, "static_analysis", meta)

    for ind in (data.get("indicators") or [])[:50]:
        text = _clean(ind)
        if text:
            _add_observation(out, "behavior", text, source, f"Binary Lab triage indicator: {text}.", "static_analysis", ind)
            _add_relation(out, root, "exhibits_behavior", {"type": "behavior", "value": text}, source, ind)

    for net in (data.get("network_indicators") or [])[:40]:
        val = _clean(net)
        typ = "url" if val.startswith(("http://", "https://")) else ("ip" if re.match(r"^\d+\.\d+\.\d+\.\d+$", val) else "domain")
        _add_observation(out, typ, val, source, f"Binary Lab extracted string IOC: {val}.", "static_analysis", net)
        _add_relation(out, root, "communicates_with", {"type": typ, "value": val}, source, net)

    for imp in (data.get("imports") or [])[:30]:
        text = _clean(imp)
        if text:
            _add_observation(out, "imported_api", text, source, f"Imported API: {text}.", "static_analysis", imp)

    report_text = _clean(data.get("report_summary") or data.get("report"))
    if report_text:
        _add_claim(out, "malware_report", report_text[:300], source, f"Binary Lab analysis summary: {report_text[:300]}.", "static_analysis", report_text)

    attribution_text = _clean(data.get("threat_attribution"))
    if attribution_text:
        first_lines = [l.strip().lstrip(">").strip() for l in attribution_text.splitlines() if l.strip() and not l.startswith("#")]
        summary = " ".join(first_lines[:4])[:300]
        _add_claim(out, "threat_attribution", summary, source, f"Threat attribution finding: {summary}", "static_analysis", attribution_text[:2000])


# ---------------------------------------------------------------------------
# Bảy nguồn mà Metis đã chuẩn hóa sẵn ở backend (intel_query.query_*): CIRCL hashlookup, Team Cymru MHR, RDAP, Shodan InternetDB, Mnemonic Passive DNS,
# Feodo Tracker và Criminal IP. Dạng dữ liệu đã biết nên chỉ đọc đúng các trường cần và KHÔNG quét văn bản tự do tìm IOC: quét như vậy sẽ biến địa chỉ
# dịch vụ của chính nguồn (service_url), tên tệp mẫu như "kernel32.dll", tên MIME ("application/vnd.ms-excel") hay tên máy chủ phân giải thành "tên miền"
# có thể pivot. Mỗi nguồn chỉ phát ra một ít bằng chứng có giá trị vì tác tử AI chỉ thấy 40-60 quan sát đầu của một vụ việc.
# Bằng chứng ÂM TÍNH (found=False, bỏ qua, lỗi) không bao giờ thành quan sát: "không thấy" không phải một sự thật về chỉ báo.
# ---------------------------------------------------------------------------
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,9}$")
# Trạng thái EPP của RDAP đáng ghi lại: tên miền bị tạm ngưng, đang bị xóa hoặc đang trong thời gian chuộc. Các trạng thái "... prohibited" là mặc định của
# mọi tên miền đang yên và không nói lên điều gì.
_RDAP_NOTABLE_STATUS = ("hold", "pending delete", "redemption", "pending restore", "revoked", "inactive")
_PDNS_ADDRESS_TYPES = {"a": "ip", "aaaa": "ip", "cname": "domain"}
_CIP_DANGEROUS_LEVELS = {"dangerous", "critical"}


def _structured_row(data: Any) -> Dict[str, Any]:
    """Bản ghi dạng dict của một nguồn đã chuẩn hóa, hoặc {} khi nguồn báo lỗi. Thẻ "tập trung" của giao diện gói dữ liệu trong `provider_data`."""
    if isinstance(data, dict) and isinstance(data.get("provider_data"), dict):
        data = data["provider_data"]
    if not isinstance(data, dict) or data.get("error"):
        return {}
    return data


def _bounded_int(value: Any, low: int, high: Optional[int]) -> Optional[int]:
    """Số nguyên trong [low, high] từ số hoặc chuỗi số; None khi thiếu, sai kiểu (bool, danh sách...) hoặc ngoài khoảng."""
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    try:
        number = int(float(str(value).strip()))
    except (ValueError, OverflowError):
        return None
    if number < low or (high is not None and number > high):
        return None
    return number


def _short(value: Any, limit: int) -> str:
    return _clean(value)[:limit]


def _safe_ip(value: str) -> str:
    """IP chuẩn hóa hoặc chuỗi rỗng; chuỗi lạ (ví dụ "[::1") không làm đổ cả bộ chuẩn hóa."""
    try:
        return normalize_ip(value)
    except ValueError:
        return ""


def _normalize_circl_hashlookup(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    """CIRCL hashlookup: hash có trong CSDL tệp đã biết (NSRL, bản phân phối hệ điều hành...). Đó là NGỮ CẢNH, không phải kết luận: tệp bị lạm dụng cũng nằm ở đó.
    FileName/ProductName chỉ là MỘT bản ghi ví dụ trong hàng trăm nghìn gói nên cố ý không dùng làm danh tính của tệp; KnownMalicious chỉ cho biết hash có trong
    một danh sách bên thứ ba (kể cả với tệp lành tính phổ biến) nên chỉ ghi vào lời giải thích, không thành tín hiệu độc hại."""
    row = _structured_row(data)
    if row.get("found") is not True:
        return
    known_in = [name for name in (_short(item, 40) for item in _as_list(row.get("known_in"))[:6]) if name][:4]
    trust = _bounded_int(row.get("trust"), 0, 100)
    packages = _bounded_int(row.get("package_count"), 1, None)
    parts = []
    if known_in:
        parts.append("in " + ", ".join(known_in))
    if trust is not None:
        parts.append(f"trust {trust}/100")
    if packages:
        parts.append(f"{packages} packages")
    value = "known file" + (f" ({'; '.join(parts)})" if parts else "")
    statement = ("CIRCL hashlookup lists this hash in known-file datasets. That is context about a file that exists in the wild, not a verdict: "
                 "legitimate software appears here, and so do tools that attackers abuse.")
    flagged = _short(row.get("known_malicious"), 80)
    if flagged:
        statement += f" A third-party list ({flagged}) also carries the hash; presence in such a list is not proof of malicious use."
    _add_observation(out, "known_file", value, source, statement, "known_file_context", {"trust": trust, "known_in": known_in, "package_count": packages})


def _normalize_cymru_mhr(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    """Team Cymru MHR: tỷ lệ phần trăm công cụ chống virus nhận ra hash. found=False nghĩa là "chưa thấy" chứ không phải "sạch" nên không sinh bằng chứng."""
    row = _structured_row(data)
    if row.get("found") is not True:
        return
    percent = _bounded_int(row.get("detection_percent"), 0, 100)
    if percent is None:
        return
    last_seen = _short(row.get("last_seen"), 25)
    seen = f"; last seen {last_seen[:10]}" if last_seen else ""
    _add_observation(out, "av_detection_percent", str(percent), source,
                     f"Team Cymru Malware Hash Registry reports that {percent}% of the antivirus engines it tracks detect this hash{seen}.",
                     "provider_summary", {"detection_percent": percent, "last_seen": last_seen})


def _normalize_rdap(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    """RDAP: tuổi tên miền, nhà đăng ký, trạng thái đáng chú ý (hold, pending delete...) và máy chủ tên khác thường. Chủ sở hữu và liên hệ cá nhân không có trong
    dữ liệu. found=False chỉ có nghĩa khi `reason` là not_registered (kèm lời nhắc rằng tên đăng ký có thể là tên khác tên đã tra); TLD không có dịch vụ RDAP
    hay giá trị không phải tên miền không nói lên điều gì về chỉ báo."""
    row = _structured_row(data)
    registered = _short(row.get("registered_domain") or row.get("domain"), 253)
    if row.get("found") is False:
        if row.get("reason") == "not_registered":
            _add_observation(out, "domain_status", "no RDAP record (possibly unregistered)", source,
                             f"RDAP has no registration record for {registered or 'the queried name'}. It may be unregistered or expired, or the registered name "
                             "may differ from the name that was queried.", "registration_context", {"reason": "not_registered", "registered_domain": registered})
        return
    if row.get("found") is not True:
        return
    subject = registered or "the domain"
    age = _bounded_int(row.get("age_days"), 0, None)
    created = _short(row.get("created"), 25)[:10]
    if age is not None:
        _add_observation(out, "domain_age_days", str(age), source,
                         f"RDAP shows {subject} was registered on {created or 'an unknown date'} ({age} days ago).",
                         "registration_context", {"created": created, "age_days": age})
    registrar = _short(row.get("registrar"), 120)
    if registrar:
        _add_observation(out, "registrar", registrar, source, f"RDAP names {registrar} as the registrar of {subject}.", "registration_context", {"registrar": registrar})
    notable: List[str] = []
    for item in _as_list(row.get("status"))[:30]:
        text = _short(item, 64).lower()
        if text and text not in notable and any(mark in text for mark in _RDAP_NOTABLE_STATUS):
            notable.append(text)
    for text in notable[:3]:
        _add_observation(out, "domain_status", text, source, f"RDAP lists the status '{text}' for {subject}.", "registration_context", {"status": text})
    subject_ref = {"type": "domain", "value": registered or _clean(root.get("value"))}
    kept = 0
    for item in _as_list(row.get("nameservers"))[:13]:
        host = normalize_domain(_short(item, 253))
        if not host or not is_domain(host) or not classify_noise("domain", host)[0]:
            continue  # máy chủ tên của nền tảng dùng chung (Cloudflare, AWS...) không phân biệt được tên miền này với hàng triệu tên khác
        _add_observation(out, "nameserver", host, source, f"RDAP lists {host} as a nameserver of {subject}.", "registration_context", {"nameserver": host})
        _add_relation(out, subject_ref, "uses_nameserver", {"type": "nameserver", "value": host}, source, {"nameserver": host})
        kept += 1
        if kept >= 6:
            break


def _internetdb_vuln_rows(value: Any) -> List[Dict[str, Any]]:
    """CVE do InternetDB suy ra. Backend trả danh sách {id, kev, ransomware, epss} đã xếp hạng; chuỗi trần (bản cũ hoặc đã bị giao diện rút gọn) vẫn đọc được."""
    rows: List[Dict[str, Any]] = []
    seen = set()
    for item in _as_list(value)[:300]:
        raw_id = item.get("id") if isinstance(item, dict) else item
        cve = _short(raw_id, 40).upper()
        if not _CVE_ID_RE.match(cve) or cve in seen:
            continue
        seen.add(cve)
        epss = item.get("epss") if isinstance(item, dict) else None
        rows.append({
            "id": cve,
            "kev": isinstance(item, dict) and item.get("kev") is True,
            "ransomware": isinstance(item, dict) and item.get("ransomware") is True,
            "epss": float(epss) if isinstance(epss, (int, float)) and not isinstance(epss, bool) and 0.0 <= float(epss) <= 1.0 else None,
        })
    rows.sort(key=lambda r: (not r["kev"], -(r["epss"] or 0.0)))  # sắp xếp ổn định: giữ thứ tự "CVE mới hơn trước" mà backend đã xếp
    return rows


def _normalize_internetdb(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    """Shodan InternetDB: cổng mở, CVE SUY RA từ phiên bản dịch vụ (không xác nhận khai thác được), thẻ và tên máy chủ của một IP công khai. Dữ liệu là ảnh chụp cũ
    (cập nhật mỗi tuần). CVE thuộc danh mục CISA KEV (đối chiếu cục bộ ở backend) mang loại riêng `known_exploited_cve` vì AI chỉ thấy loại và giá trị."""
    row = _structured_row(data)
    if row.get("found") is not True:
        return
    ip = _short(row.get("ip"), 64) or _clean(root.get("value"))
    ports_total = _bounded_int(row.get("ports_total"), 0, None) or 0
    ports = [p for p in _as_list(row.get("ports"))[:200] if isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535][:12]
    for port in ports:
        more = f" ({ports_total} open ports in total)" if ports_total > len(ports) else ""
        _add_observation(out, "open_port", str(port), source, f"Shodan InternetDB lists open port {port}{more}.", "infra_context", {"port": port, "ports_total": ports_total})
    vulns = _internetdb_vuln_rows(row.get("vulns"))
    vulns_total = max(_bounded_int(row.get("vulns_total"), 0, None) or 0, len(vulns))
    for vuln in vulns[:8]:
        note = "; CISA KEV lists it as exploited in the wild (matched against the local catalog)" if vuln["kev"] else ""
        if vuln["ransomware"]:
            note += "; known ransomware campaign use"
        if vuln["epss"] is not None:
            note += f"; EPSS {vuln['epss']:.3f}"
        more = f" ({vulns_total} inferred CVEs in total)" if vulns_total > min(len(vulns), 8) else ""
        _add_observation(out, "known_exploited_cve" if vuln["kev"] else "cve", vuln["id"], source,
                         f"Shodan InternetDB infers {vuln['id']} for {ip} from a service version; this is not confirmed to be exploitable{note}{more}.",
                         "inferred_from_banner", {"cve": vuln["id"], "kev": vuln["kev"], "epss": vuln["epss"]})
    for tag in _as_list(row.get("tags"))[:6]:
        label = _short(tag, 40)
        if label:
            _add_observation(out, "tag", label, source, f"Shodan InternetDB tag: {label}.", "provider_tag", {"tag": label})
    ip_ref = {"type": "ip", "value": ip}
    for item in _as_list(row.get("hostnames"))[:5]:
        host = normalize_domain(_short(item, 253))
        if host and is_domain(host):
            _add_observation(out, "domain", host, source, f"Shodan InternetDB lists the hostname {host} for {ip}.", "infra_context", {"hostname": host})
            _add_relation(out, ip_ref, "has_hostname", {"type": "domain", "value": host}, source, {"hostname": host})


def _normalize_mnemonic_pdns(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    """Mnemonic Passive DNS: lịch sử phân giải mới thấy nhất trước. Một quan sát tóm tắt (kèm cảnh báo bị chặn trần, lấy mẫu hay ngày ước lượng) và tối đa vài địa chỉ
    hoặc tên đáng pivot. Với IP chung (hosting dùng chung) danh sách tên có thể không liên quan nhau nên chỉ lấy vài bản ghi mới nhất."""
    row = _structured_row(data)
    if row.get("found") is not True:
        return
    records = [r for r in _as_list(row.get("records"))[:100] if isinstance(r, dict)]
    if not records:
        return
    kind = "ip" if row.get("kind") == "ip" else "domain"
    indicator = _short(row.get("indicator"), 253) or _clean(root.get("value"))
    total = max(_bounded_int(row.get("total"), 0, None) or 0, len(records))
    caveats = []
    if row.get("total_capped") is True:
        caveats.append("count capped")
    if row.get("sampled") is True:
        caveats.append("sampled")
    if row.get("degraded") is True:
        caveats.append("dates estimated")
    first, last = _short(row.get("first_seen"), 25)[:10], _short(row.get("last_seen"), 25)[:10]
    span = f", {first} to {last}" if first and last else ""
    value = f"{total}{'+' if row.get('total_capped') is True else ''} records{span}" + (f" ({', '.join(caveats)})" if caveats else "")
    _add_observation(out, "passive_dns_summary", value, source,
                     f"Mnemonic passive DNS holds {total} resolution record(s) for {indicator}. Its sensors cover only part of the Internet, so a short history "
                     "does not make the name new and an empty one does not make it safe.", "passive_dns", {"total": total, "first_seen": first, "last_seen": last})
    seen = set()
    shown = 0
    for rec in records:
        record_type = _short(rec.get("type"), 10).lower()
        answer_type = _PDNS_ADDRESS_TYPES.get(record_type)
        query = normalize_domain(_short(rec.get("query"), 253))
        answer = _short(rec.get("answer"), 253).lower().rstrip(".")
        if not answer_type or not query or not is_domain(query):
            continue
        answer = _safe_ip(answer) if answer_type == "ip" else normalize_domain(answer)
        if not answer or (answer_type == "domain" and not is_domain(answer)) or (query, answer) in seen:
            continue
        seen.add((query, answer))
        raw = {"type": record_type, "query": query, "answer": answer, "count": _bounded_int(rec.get("count"), 0, None),
               "first_seen": _short(rec.get("first_seen"), 25)[:10], "last_seen": _short(rec.get("last_seen"), 25)[:10]}
        _add_relation(out, {"type": "domain", "value": query}, "resolves_to" if answer_type == "ip" else "cname_to", {"type": answer_type, "value": answer}, source, raw)
        # Tên miền gốc: pivot sang địa chỉ/tên đích. IP gốc: pivot sang tên miền đã từng phân giải về nó (CNAME không có nghĩa với IP).
        if shown < 8 and (kind == "domain" or answer_type == "ip"):
            typ, value = (answer_type, answer) if kind == "domain" else ("domain", query)
            _add_observation(out, typ, value, source, f"Mnemonic passive DNS: {query} {record_type.upper()} {answer}.", "passive_dns", raw)
            shown += 1
        if len(seen) >= 10:
            break


def _normalize_feodotracker(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    """Feodo Tracker (abuse.ch): danh sách chặn máy chủ điều khiển (C2) của botnet. Có trong danh sách là tín hiệu mạnh; KHÔNG có trong danh sách chỉ là "chưa thấy"."""
    row = _structured_row(data)
    if row.get("found") is not True:
        return
    ip = _short(row.get("ip"), 64) or _clean(root.get("value"))
    malware = _short(row.get("malware"), 80)
    status = _short(row.get("status"), 20).lower()
    port = _bounded_int(row.get("port"), 1, 65535)
    first, last = _short(row.get("first_seen"), 25)[:10], _short(row.get("last_online"), 25)[:10]
    value = f"{malware or 'botnet'} C2" + (f" on port {port}" if port else "") + (f" ({status})" if status else "")
    when = (f" First seen {first}." if first else "") + (f" Last online {last}." if last else "")
    _add_observation(out, "botnet_c2_listing", value, source,
                     f"Feodo Tracker (abuse.ch) lists {ip} as a botnet command-and-control server{f' for {malware}' if malware else ''}.{when}",
                     "curated_ioc", {"malware": malware, "status": status, "port": port, "first_seen": first, "last_online": last})
    if malware:
        _add_claim(out, "malware", malware, source, f"Feodo Tracker associates {ip} with the botnet malware {malware}.", "curated_ioc", {"malware": malware})
        _add_relation(out, {"type": "ip", "value": ip}, "associated_malware_claim", {"type": "malware", "value": malware}, source, {"malware": malware})
    as_name = _short(row.get("as_name"), 120)
    if as_name:
        _add_observation(out, "hosting_org", as_name, source, f"Feodo Tracker reports hosting context {as_name}.", "infra_context", {"as_name": as_name})
    as_number = _bounded_int(row.get("as_number"), 1, 4294967295)
    if as_number:
        _add_observation(out, "asn", f"AS{as_number}", source, f"Feodo Tracker reports ASN AS{as_number}.", "infra_context", {"as_number": as_number})


def _normalize_criminalip(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    """Criminal IP (cần khóa API): mức rủi ro (Safe/Low/Moderate/Dangerous/Critical), cờ như VPN/Tor/Scanner, cổng mở và CVE của một IP, hoặc mức rủi ro và nhãn
    vấn đề của các lần quét đã có cho một tên miền. Báo cáo rỗng (found=False) không phát ra gì."""
    row = _structured_row(data)
    if not row or row.get("found") is False:
        return
    is_ip = bool(_clean(row.get("ip")))
    subject = _short(row.get("ip") or row.get("domain"), 253) or _clean(root.get("value"))
    level = _short(row.get("risk_level"), 20)
    if level:
        directions = ""
        if is_ip:
            inbound, outbound = _short(row.get("risk_level_inbound"), 20), _short(row.get("risk_level_outbound"), 20)
            directions = f" (inbound {inbound or 'unknown'}, outbound {outbound or 'unknown'})" if inbound or outbound else ""
        _add_observation(out, "risk_level", level, source, f"Criminal IP rates {subject} as {level}{directions}.", "reputation", {"risk_level": level})
    labels: List[str] = []
    for item in _as_list(row.get("issues"))[:12] + _as_list(row.get("categories"))[:8]:
        label = _short(item, 60)
        if label and label not in labels:
            labels.append(label)
    for label in labels[:6]:
        _add_observation(out, "tag", label, source, f"Criminal IP flags {subject}: {label}.", "provider_tag", {"tag": label})
    if not is_ip:
        return
    ports = _first_dict(row, ["open_ports"])
    for item in [p for p in _as_list(ports.get("items"))[:50] if isinstance(p, dict)][:10]:
        number = _bounded_int(item.get("port"), 1, 65535)
        if number is None:
            continue
        service = " ".join(part for part in (_short(item.get("service"), 60), _short(item.get("version"), 40)) if part)
        flag = "; flagged as vulnerable" if item.get("vulnerable") is True else ""
        _add_observation(out, "open_port", str(number), source, f"Criminal IP lists open port {number}{f' ({service})' if service else ''}{flag}.", "infra_context", {"port": number, "service": service})
    vulns = _first_dict(row, ["vulnerability"])
    for item in [v for v in _as_list(vulns.get("items"))[:50] if isinstance(v, dict)][:8]:
        cve = _short(item.get("cve_id"), 40).upper()
        if not _CVE_ID_RE.match(cve):
            continue
        cvss = item.get("cvss")
        score = f"; CVSS {cvss}" if isinstance(cvss, (int, float)) and not isinstance(cvss, bool) else ""
        _add_observation(out, "cve", cve, source, f"Criminal IP associates {cve} with {subject}{score}.", "inferred_from_banner", {"cve": cve, "cvss": cvss})
    org = _short(row.get("organization") or row.get("as_name"), 120)
    if org:
        _add_observation(out, "hosting_org", org, source, f"Criminal IP reports hosting context {org}.", "infra_context", {"organization": org})
    as_number = _bounded_int(row.get("as_number"), 1, 4294967295)
    if as_number:
        _add_observation(out, "asn", f"AS{as_number}", source, f"Criminal IP reports ASN AS{as_number}.", "infra_context", {"as_number": as_number})


# Ý nghĩa của mệnh đề `all` cuối bản ghi SPF và của chính sách DMARC, viết cho tác tử AI đọc. "-all" và "~all" rất phổ biến ở tên miền lành tính nên đây chỉ là bối cảnh.
_DNS_SPF_MEANING = {
    "-all": "hard fail: servers the record does not list are told to be rejected",
    "~all": "soft fail: mail from unlisted servers is usually accepted but marked as suspicious",
    "?all": "neutral: no position on mail from unlisted servers",
    "+all": "pass: every server is authorised to send mail for the domain, so the record protects nothing",
    "redirect": "the policy is delegated to another domain's record",
    "none": "no 'all' mechanism, so unlisted servers get no defined result",
}
_DNS_DMARC_MEANING = {
    "reject": "mail that fails authentication should be rejected",
    "quarantine": "mail that fails authentication should be treated as suspicious",
    "none": "monitoring only: mail that fails authentication is still delivered",
}
_DNS_MAIL_FLOW = {
    "receives": ("receives mail", "publishes MX records for servers that accept its mail"),
    "null_mx": ("null MX", "declares with a null MX record (RFC 7505) that it accepts no mail"),
    "no_mx": ("no MX", "publishes no MX record, so senders fall back to its address record, if it has one"),
}
_DNS_ISSUE_TEXT = {
    "plus_all": "it allows any server to send mail",
    "neutral_all": "it takes no position on unlisted servers",
    "no_all": "it has no 'all' mechanism",
    "ptr_mechanism": "it uses the discouraged ptr mechanism",
    "too_many_lookups": "it needs more than 10 DNS lookups, which makes SPF fail with a permanent error",
    "invalid_syntax": "it contains terms that are not valid SPF",
    "multiple_records": "more than one record is published, which is a permanent error",
    "policy_none": "the policy only monitors",
    "partial_pct": "the policy applies to only part of the mail (pct below 100)",
    "no_aggregate_reports": "it requests no aggregate reports (no rua)",
    "subdomain_weaker": "the subdomain policy is weaker than the domain policy",
    "invalid_policy": "it has no valid p= policy",
}


def _dns_issue_note(issues: Any) -> str:
    """Các vấn đề của bản ghi SPF/DMARC thành một mệnh đề cuối câu; vấn đề lạ bị bỏ chứ không đưa nguyên văn từ dữ liệu vào câu."""
    texts: List[str] = []
    for item in _as_list(issues)[:12]:
        text = _DNS_ISSUE_TEXT.get(_short(item, 40))
        if text and text not in texts:
            texts.append(text)
    return f" Noted: {'; '.join(texts)}." if texts else ""


def _dns_row_host(item: Any, key: str) -> str:
    """Tên máy chủ hợp lệ và đáng pivot từ một dòng bản ghi; chuỗi rỗng khi sai dạng hoặc là nền tảng dùng chung (Cloudflare, AWS...), nơi tên không phân biệt được tên miền này."""
    host = normalize_domain(_short(item.get(key) if isinstance(item, dict) else item, 253))
    if not host or not is_domain(host) or not classify_noise("domain", host)[0]:
        return ""
    return host


def _normalize_protective_dns(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    """Protective DNS (bộ giải DNS lọc mã độc của Cloudflare): bằng chứng duy nhất là tên miền BỊ CHẶN (nằm trong danh sách mã độc hoặc lừa đảo của nhà cung cấp). Không bị chặn,
    không kết luận được ("inconclusive": 0.0.0.0 không có dấu hiệu chặn), bỏ qua và lỗi chỉ là "chưa thấy" chứ không phải bằng chứng lành tính, nên không bao giờ thành quan sát."""
    row = _structured_row(data)
    if row.get("blocked") is not True:
        return
    # Tên đi vào câu chữ của bằng chứng nên chỉ nhận tên miền hợp lệ (xem _normalize_dns_email).
    name = next((host for host in (normalize_domain(_short(row.get("domain"), 253)), normalize_domain(_clean(root.get("value")))) if host and is_domain(host)), "")
    subject = name or "the domain"
    marker = _short(row.get("resolver_note"), 100)
    via = f" ({marker})" if marker else ""
    unfiltered = row.get("unfiltered") if isinstance(row.get("unfiltered"), dict) else {}
    addresses = [ip for ip in (_safe_ip(_short(item, 64)) for item in _as_list(unfiltered.get("addresses"))[:10]) if ip][:4]
    if unfiltered.get("state") == "resolves" and addresses:
        tail = f" The unfiltered resolver still returns {', '.join(addresses[:3])}."
    elif unfiltered.get("state") == "nxdomain":
        tail = " The unfiltered resolver no longer resolves the name, so it may have been taken down."
    else:
        tail = ""
    _add_observation(out, "protective_dns_block", "blocked", source,
                     f"Cloudflare's malware-blocking DNS resolver (1.1.1.2) refuses to resolve {subject}{via}: the domain is on its malware or phishing list.{tail}",
                     "curated_ioc", {"basis": _short(row.get("basis"), 30), "marker": marker})
    subject_ref = {"type": "domain", "value": name}
    for ip in addresses:
        routable, reason = classify_noise("ip", ip)
        note = "" if routable else f" ({reason.replace('_', ' ')})"
        _add_observation(out, "ip", ip, source, f"The unfiltered resolver returns {ip} for the blocked domain {subject}{note}.", "dns_record", {"address": ip})
        if routable and name:
            _add_relation(out, subject_ref, "resolves_to", {"type": "ip", "value": ip}, source, {"address": ip})


def _normalize_dns_email(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    """DNS & Email Auth: bản ghi DNS HIỆN TẠI (A/AAAA, NS, MX, CNAME) và tư thế SPF/DMARC của một tên miền. Đây là ngữ cảnh, không phải kết luận: tên miền lành tính và độc hại
    đều có bản ghi, và "không có SPF/DMARC" cũng là chuyện thường của tên miền không gửi thư. NXDOMAIN và "không có bản ghi" là câu trả lời trực tiếp của DNS nên được ghi lại; mọi
    kết quả khác của found=False (tên nội bộ không gửi đi, không phải tên miền), lỗi, và phần truy vấn lỗi ("unknown") không bao giờ thành quan sát."""
    row = _structured_row(data)
    # Tên đi vào câu chữ của bằng chứng nên chỉ nhận tên miền hợp lệ: giá trị lạ (có khoảng trắng, lời nhắn) không được lọt vào câu mà tác tử AI sẽ đọc.
    name = next((host for host in (normalize_domain(_short(row.get("domain"), 253)), normalize_domain(_clean(root.get("value")))) if host and is_domain(host)), "")
    subject = name or "the domain"
    if row.get("found") is False:
        if row.get("nxdomain") is True:
            _add_observation(out, "dns_status", "NXDOMAIN", source,
                             f"DNS answers NXDOMAIN for {subject}: the name does not exist right now. It may be unregistered, expired or taken down; "
                             "that says nothing about how it was used before.", "dns_record", {"status": "NXDOMAIN"})
        elif row.get("reason") == "no_records":
            _add_observation(out, "dns_status", "no records", source,
                             f"{subject} exists in DNS but publishes no address, name server, mail, text or CAA records.", "dns_record", {"status": "no_records"})
        return
    if row.get("found") is not True:
        return
    records = row.get("records") if isinstance(row.get("records"), dict) else {}
    email = row.get("email") if isinstance(row.get("email"), dict) else {}
    subject_ref = {"type": "domain", "value": name}
    shown = 0
    for kind, item in [(kind, item) for kind in ("A", "AAAA") for item in _as_list(records.get(kind))[:20]]:
        ip = _safe_ip(_short(item.get("value") if isinstance(item, dict) else item, 64))
        if not ip:
            continue
        routable, reason = classify_noise("ip", ip)
        note = "" if routable else f" ({reason.replace('_', ' ')})"
        _add_observation(out, "ip", ip, source, f"DNS {kind} record: {subject} resolves to {ip}{note}.", "dns_record", {"type": kind, "address": ip})
        if routable:
            _add_relation(out, subject_ref, "resolves_to", {"type": "ip", "value": ip}, source, {"type": kind, "address": ip})
        shown += 1
        if shown >= 4:
            break
    kept = 0
    for item in _as_list(records.get("NS"))[:13]:
        host = _dns_row_host(item, "value")
        if not host:
            continue
        _add_observation(out, "nameserver", host, source, f"DNS NS record: {host} is a name server of {subject}.", "dns_record", {"nameserver": host})
        _add_relation(out, subject_ref, "uses_nameserver", {"type": "nameserver", "value": host}, source, {"nameserver": host})
        kept += 1
        if kept >= 4:
            break
    kept = 0
    for item in _as_list(records.get("MX"))[:10]:
        host = "" if isinstance(item, dict) and item.get("null") is True else _dns_row_host(item, "host")
        if not host:
            continue
        priority = _bounded_int(item.get("priority"), 0, 65535) if isinstance(item, dict) else None
        _add_observation(out, "mail_server", host, source, f"DNS MX record: mail for {subject} is handled by {host}" + (f" (priority {priority})" if priority is not None else "") + ".",
                         "dns_record", {"host": host, "priority": priority})
        _add_relation(out, subject_ref, "uses_mail_server", {"type": "mail_server", "value": host}, source, {"host": host, "priority": priority})
        kept += 1
        if kept >= 3:
            break
    kept = 0
    for item in _as_list(records.get("CNAME"))[:5]:
        host = normalize_domain(_short(item.get("value") if isinstance(item, dict) else item, 253))
        if not host or not is_domain(host) or host == name:
            continue
        _add_observation(out, "domain", host, source, f"DNS CNAME record: {subject} is an alias of {host}.", "dns_record", {"cname": host})
        _add_relation(out, subject_ref, "cname_to", {"type": "domain", "value": host}, source, {"cname": host})
        kept += 1
        if kept >= 2:
            break
    flow = _DNS_MAIL_FLOW.get(_short(email.get("mail_flow"), 12))
    if flow:
        _add_observation(out, "mail_flow", flow[0], source, f"{subject} {flow[1]}.", "dns_record", {"mail_flow": flow[0]})
    spf = email.get("spf") if isinstance(email.get("spf"), dict) else {}
    spf_state = _short(spf.get("state"), 12)
    if spf_state == "absent":
        _add_observation(out, "spf_policy", "absent", source,
                         f"{subject} publishes no SPF record, so receivers cannot check which servers may send its mail. Parked, new and throwaway domains often look like this, "
                         "and so do domains that never send mail.", "email_auth", {"state": "absent"})
    elif spf_state in ("present", "multiple"):
        policy = _short(spf.get("policy"), 12)
        meaning = _DNS_SPF_MEANING.get(policy)
        if spf_state == "multiple":
            value, lead = "multiple records", f"{subject} publishes more than one SPF record"
        elif meaning:
            value, lead = policy, f"The SPF policy of {subject} is {policy} ({meaning})"
        else:
            value = lead = ""
        if value:
            _add_observation(out, "spf_policy", value, source, f"{lead}.{_dns_issue_note(spf.get('issues'))}", "email_auth", {"state": spf_state, "policy": policy})
        # Máy được liệt kê trong SPF của một tên miền độc hại thường chính là hạ tầng gửi thư của kẻ tấn công: đáng pivot. Chỉ lấy địa chỉ của MỘT máy, không lấy dải mạng.
        taken = 0
        for item in _as_list(spf.get("ips"))[:10]:
            ip = _safe_ip(_short(item, 64))
            if not ip:
                continue
            _add_observation(out, "ip", ip, source, f"The SPF record of {subject} authorises {ip} to send mail for the domain.", "email_auth", {"spf_ip": ip})
            taken += 1
            if taken >= 3:
                break
    dmarc = email.get("dmarc") if isinstance(email.get("dmarc"), dict) else {}
    dmarc_state = _short(dmarc.get("state"), 12)
    if dmarc_state == "absent":
        checked = _short(dmarc.get("also_checked"), 253)
        where = f" or its organizational domain {checked}" if checked else ""
        _add_observation(out, "dmarc_policy", "absent", source,
                         f"No DMARC record was found for {subject}{where}, so receivers have no published instruction for mail that fails authentication.",
                         "email_auth", {"state": "absent"})
    elif dmarc_state == "present":
        policy = _short(dmarc.get("policy"), 12).lower()
        meaning = _DNS_DMARC_MEANING.get(policy)
        if meaning:
            pct = _bounded_int(dmarc.get("pct"), 0, 100)
            value = policy + (f" ({pct}%)" if pct is not None and pct < 100 else "")
            inherited = _short(dmarc.get("inherited_from"), 253)
            where = f", inherited from {inherited}," if inherited else ""
            _add_observation(out, "dmarc_policy", value, source,
                             f"The DMARC policy of {subject}{where} is p={policy} ({meaning}).{_dns_issue_note(dmarc.get('issues'))}", "email_auth", {"state": "present", "policy": policy, "pct": pct})
    elif dmarc_state == "multiple":
        _add_observation(out, "dmarc_policy", "multiple records", source,
                         f"{subject} publishes more than one DMARC record, so receivers ignore all of them.", "email_auth", {"state": "multiple"})
    elif dmarc_state == "invalid":
        _add_observation(out, "dmarc_policy", "invalid", source,
                         f"{subject} has a DMARC record without a valid p= policy, so receivers ignore it.", "email_auth", {"state": "invalid"})


# Khóa là tên nguồn đã bỏ mọi ký tự không phải chữ-số ("criminal-ip", "Criminal_IP" đều thành "criminalip"): thẻ "tập trung" của giao diện đặt tên theo nhãn hiển thị
# ("Team Cymru MHR" -> "team-cymru-mhr") chứ không theo mã nguồn.
_STRUCTURED_NORMALIZERS = {
    "circlhashlookup": _normalize_circl_hashlookup,
    "cymrumhr": _normalize_cymru_mhr,
    "teamcymrumhr": _normalize_cymru_mhr,
    "rdap": _normalize_rdap,
    "rdapdomainregistration": _normalize_rdap,
    "internetdb": _normalize_internetdb,
    "shodaninternetdb": _normalize_internetdb,
    "mnemonicpdns": _normalize_mnemonic_pdns,
    "mnemonicpassivedns": _normalize_mnemonic_pdns,
    "feodotracker": _normalize_feodotracker,
    "criminalip": _normalize_criminalip,
    "dnsemail": _normalize_dns_email,
    "dnsemailauth": _normalize_dns_email,
    "dnsemailauthspfdmarc": _normalize_dns_email,
    "protectivedns": _normalize_protective_dns,
    "protectivednsmalwareblockingresolver": _normalize_protective_dns,
}


def _normalize_generic_claims(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]], parent_key: str = "", budget: Optional[Dict[str, int]] = None) -> None:
    if budget is None:
        budget = {"nodes": 0}
    if budget["nodes"] > 1800:
        return
    budget["nodes"] += 1
    if isinstance(data, dict):
        for key, value in list(data.items())[:120]:
            key_l = str(key or "").lower()
            if key_l in ACTOR_KEYS:
                for item in _scalar_values(value):
                    _add_claim(out, "actor", item, source, f"{source} names actor/cluster {item}.", "external_provider", {key: value})
                    _add_relation(out, root, "reported_actor_claim", {"type": "actor", "value": item}, source, {key: value})
            elif key_l in MALWARE_KEYS:
                for item in _scalar_values(value):
                    _add_claim(out, "malware", item, source, f"{source} names malware/tool context {item}.", "external_provider", {key: value})
                    _add_relation(out, root, "reported_malware_claim", {"type": "malware", "value": item}, source, {key: value})
            elif key_l in REPORT_KEYS and isinstance(value, str):
                item = _clean(value)
                if item and len(item) > 5:
                    _add_claim(out, "report", item, source, f"{source} references report/pulse {item}.", "provider_report", {key: value})
            _normalize_generic_claims(source, value, root, out, key_l, budget)
    elif isinstance(data, list):
        for item in data[:120]:
            _normalize_generic_claims(source, item, root, out, parent_key, budget)


def _normalize_embedded_relationships(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]], budget: Optional[Dict[str, int]] = None) -> None:
    if budget is None:
        budget = {"nodes": 0}
    if budget["nodes"] > 1200:
        return
    budget["nodes"] += 1
    if isinstance(data, dict):
        rels = data.get("relationships")
        if isinstance(rels, list):
            for rel in rels[:80]:
                if not isinstance(rel, dict):
                    continue
                src = {"type": _clean(rel.get("source_type")) or root.get("type") or "artifact", "value": _clean(rel.get("source")) or root.get("value") or ""}
                dst = {"type": _clean(rel.get("target_type")) or "entity", "value": _clean(rel.get("target"))}
                relation = _clean(rel.get("relation")) or "related_to"
                _add_relation(out, src, relation, dst, source, rel)
        for value in list(data.values())[:120]:
            _normalize_embedded_relationships(source, value, root, out, budget)
    elif isinstance(data, list):
        for item in data[:120]:
            _normalize_embedded_relationships(source, item, root, out, budget)


def _extract_artifacts(data: Any, source: str, out: Dict[str, List[Dict[str, Any]]], budget: Optional[Dict[str, int]] = None, field_context: str = "") -> None:
    if budget is None:
        budget = {"nodes": 0}
    if budget["nodes"] > 2000:
        return
    budget["nodes"] += 1
    if isinstance(data, dict):
        for key, value in list(data.items())[:140]:
            if str(key).lower() in PROVIDER_ENDPOINT_KEYS:
                continue
            sub_field = f"{field_context}.{key}" if field_context else str(key)
            _extract_artifacts(value, source, out, budget, sub_field)
    elif isinstance(data, list):
        for item in data[:120]:
            _extract_artifacts(item, source, out, budget, field_context)
    elif isinstance(data, str):
        text = data[:8000]
        ctx_desc = f" (field: {field_context})" if field_context else ""
        for value in URL_RE.findall(text)[:60]:
            _add_observation(out, "url", normalize_url(value.rstrip("),.;")), source, f"URL observed in {source}{ctx_desc}.", "observed", value)
        for value in HASH_RE.findall(text)[:60]:
            _add_observation(out, "hash", value.lower(), source, f"Hash observed in {source}{ctx_desc}.", "observed", value)
        for value in CVE_RE.findall(text)[:40]:
            _add_observation(out, "cve", value.upper(), source, f"CVE observed in {source}{ctx_desc}.", "observed", value)
        for value in IP_RE.findall(text)[:60]:
            _add_observation(out, "ip", normalize_ip(value), source, f"IP observed in {source}{ctx_desc}.", "observed", value)
        for value in DOMAIN_RE.findall(text)[:80]:
            domain = normalize_domain(value)
            if is_domain(domain) and not domain.endswith((".local", ".example", ".test")):
                _add_observation(out, "domain", domain, source, f"Domain observed in {source}{ctx_desc}.", "observed", value)


def classify_noise(typ: str, value: str) -> Tuple[bool, str]:
    """
    Evaluates whether an IOC is likely benign, shared, or noise.
    Returns (pivot_value: bool, noise_reason: str).
    """
    text = str(value or "").strip().lower()
    if not text:
        return False, "empty_value"

    if typ == "ip":
        try:
            parsed = ipaddress.ip_address(text)
            if str(parsed) in PUBLIC_RESOLVERS:
                return False, "public_dns_resolver"
            if (
                parsed.is_private
                or parsed.is_loopback
                or parsed.is_link_local
                or parsed.is_multicast
                or parsed.is_reserved
                or parsed.is_unspecified
            ):
                return False, "non_routable_ip"
        except ValueError:
            pass

    if typ in ("domain", "url"):
        domain = text
        if "://" in domain:
            from urllib.parse import urlparse
            parsed_url = urlparse(domain)
            domain = parsed_url.hostname or text
            if CERT_SUPPORT_PATH_RE.search(parsed_url.path or ""):
                return False, "ca_support_endpoint"

        for ca_d in CA_AND_CERT_DOMAINS:
            if domain == ca_d or domain.endswith(f".{ca_d}"):
                return False, "ca_support_endpoint"

        parts = domain.split(".")
        if parts and parts[0] in CERT_SUPPORT_HOST_TERMS:
            return False, "ca_support_endpoint"

        for shared_d in SHARED_PLATFORM_DOMAINS:
            if domain == shared_d or domain.endswith(f".{shared_d}"):
                return False, "shared_cloud_infrastructure"

        for rep_d in REPORTING_AND_SANDBOX_DOMAINS:
            if domain == rep_d or domain.endswith(f".{rep_d}"):
                return False, "security_reporting_domain"

        generic_clouds = {
            "amazonaws.com", "azure.com", "microsoft.com", "google.com",
            "googleapis.com", "1e100.net", "cloudfront.net", "appspot.com",
            "windows.net", "live.com", "office.com"
        }
        for gc in generic_clouds:
            if domain == gc or domain.endswith(f".{gc}"):
                return False, "shared_cloud_infrastructure"

    return True, ""


def _add_observation(out: Dict[str, List[Dict[str, Any]]], typ: str, value: str, source: str, statement: str, confidence: str, raw: Any) -> None:
    value = _normalize_value(typ, value)
    if not value:
        return
    pivot_val, noise_reason = classify_noise(typ, value)
    out["observations"].append({
        "type": typ,
        "value": value,
        "source": source,
        "statement": statement,
        "confidence": confidence,
        "evidence_type": "OBSERVATION",
        "pivot_value": pivot_val,
        "noise_reason": noise_reason,
        "raw": _small_raw(raw)
    })


def _add_claim(out: Dict[str, List[Dict[str, Any]]], claim_type: str, value: str, source: str, statement: str, confidence: str, raw: Any) -> None:
    value = _clean(value)
    if not value:
        return
    src_lower = str(source).lower()
    is_report = (
        src_lower in {"malware_news", "cti_articles", "rss_intel", "orkl", "cb", "report", "article"}
        or claim_type.lower() in REPORT_KEYS
    )
    ev_type = "REPORT_CLAIM" if is_report else "PROVIDER_CLAIM"
    pivot_val, noise_reason = classify_noise("claim", value)
    out["claims"].append({
        "claim_type": claim_type,
        "value": value[:300],
        "source": source,
        "statement": statement,
        "confidence": confidence,
        "evidence_type": ev_type,
        "pivot_value": pivot_val,
        "noise_reason": noise_reason,
        "raw": _small_raw(raw)
    })


def _add_relation(out: Dict[str, List[Dict[str, Any]]], src: Dict[str, str], relation: str, dst: Dict[str, str], source: str, raw: Any) -> None:
    source_value = _clean(src.get("value"))
    target_value = _clean(dst.get("value"))
    if not source_value or not target_value:
        return
    src_type = _clean(src.get("type")) or "artifact"
    dst_type = _clean(dst.get("type")) or "entity"
    rel_name = _clean(relation) or "related_to"
    out["relationships"].append({
        "source_type": src_type,
        "source_value": source_value[:500],
        "relation": rel_name,
        "target_type": dst_type,
        "target_value": target_value[:500],
        "source_entity": f"{src_type}:{source_value[:500]}",
        "target_entity": f"{dst_type}:{target_value[:500]}",
        "evidence_source": source,
        "evidence_ids": [],
        "raw": _small_raw(raw),
    })


def _root(context: Dict[str, Any]) -> Dict[str, str]:
    query = context.get("query") if isinstance(context, dict) else {}
    return {
        "type": str(context.get("page") or "artifact") if isinstance(context, dict) else "artifact",
        "value": str(query.get("value") or "").strip() if isinstance(query, dict) else "",
    }


def _provider_like_top_level(context: Dict[str, Any]) -> List[Tuple[str, Any]]:
    if not isinstance(context, dict):
        return []
    skip = {"page", "title", "query", "providers", "artifacts", "context_meta", "visible_text", "findings", "intelligence", "intel_summary"}
    out = []
    for key, value in context.items():
        if key in skip or not isinstance(value, (dict, list)):
            continue
        out.append((str(key), value))
    return out


def _rows(data: Any) -> List[Dict[str, Any]]:
    if isinstance(data, dict):
        if isinstance(data.get("data"), list):
            return [x for x in data["data"] if isinstance(x, dict)]
        if isinstance(data.get("results"), list):
            return [x for x in data["results"] if isinstance(x, dict)]
        if isinstance(data.get("urls"), list):
            return [x for x in data["urls"] if isinstance(x, dict)]
        if isinstance(data.get("payloads"), list):
            return [x for x in data["payloads"] if isinstance(x, dict)]
        return [data]
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    return []


def _find_lists_by_key(data: Any, keys: Iterable[str], out: Optional[List[List[Any]]] = None, budget: Optional[Dict[str, int]] = None) -> List[List[Any]]:
    if out is None:
        out = []
    if budget is None:
        budget = {"nodes": 0}
    if budget["nodes"] > 1000:
        return out
    budget["nodes"] += 1
    if isinstance(data, dict):
        for key, value in data.items():
            if str(key).lower() in keys and isinstance(value, list):
                out.append(value)
            _find_lists_by_key(value, keys, out, budget)
    elif isinstance(data, list):
        for item in data[:120]:
            _find_lists_by_key(item, keys, out, budget)
    return out


def _first_dict(data: Any, keys: Iterable[str]) -> Dict[str, Any]:
    if not isinstance(data, dict):
        return {}
    current = data
    for key in keys:
        value = current.get(key) if isinstance(current, dict) else None
        if not isinstance(value, dict):
            return {}
        current = value
    return current


def _scalar_values(value: Any) -> List[str]:
    if isinstance(value, str):
        return [_clean(value)] if _clean(value) else []
    if isinstance(value, dict):
        vals = []
        for key in ("name", "value", "label", "family", "malware", "actor"):
            if key in value:
                vals.extend(_scalar_values(value.get(key)))
        return vals
    if isinstance(value, list):
        vals = []
        for item in value[:30]:
            vals.extend(_scalar_values(item))
        return vals
    return []


def _as_list(value: Any) -> List[Any]:
    if isinstance(value, list):
        return value
    if value is None:
        return []
    return [value]


def _clean(value: Any) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip(" \t\r\n\"'")
    if not text or PLACEHOLDER_RE.match(text) or "truncated-depth" in text.lower() or "more item(s) omitted" in text.lower():
        return ""
    return text[:500]


def _normalize_value(typ: str, value: str) -> str:
    value = _clean(value)
    if not value:
        return ""
    if typ == "domain":
        value = normalize_domain(value)
        return value if is_domain(value) else ""
    if typ == "ip":
        value = normalize_ip(value)
        return value if is_ip(value) else ""
    if typ == "url":
        value = normalize_url(value)
        return value if is_url(value) else ""
    if typ == "hash":
        value = value.lower()
        return value if is_hash(value) else ""
    return value[:500]


def _small_raw(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k)[:80]: _small_raw(v) for k, v in list(value.items())[:12]}
    if isinstance(value, list):
        return [_small_raw(v) for v in value[:12]]
    if isinstance(value, str):
        return value[:700]
    return value


def _merge(target: Dict[str, List[Dict[str, Any]]], source: Dict[str, List[Dict[str, Any]]]) -> None:
    for key in ("observations", "claims", "relationships"):
        target[key].extend(source.get(key) or [])


def _evidence_id(bucket: str, key: Tuple[str, ...], used: Set[str]) -> str:
    """Mã bằng chứng suy ra từ nội dung (loại bằng chứng, loại, giá trị, nguồn), duy nhất trong vụ việc và giống nhau giữa các lần chạy.

    Trước đây mã được đánh số tuần tự (ev-001, ev-002...) cho TỪNG lần chuẩn hóa, nên nguồn nào cũng bắt đầu lại từ ev-001: bằng chứng của hai nguồn khác nhau mang
    cùng một mã, tác tử AI trích dẫn "ev-001" không chỉ ra được đúng một dòng, quan hệ nối nhầm bằng chứng và danh mục trích dẫn của báo cáo bị dòng sau ghi đè.
    Chạy lại cùng một nguồn cho cùng mã, nên dòng cũ được giữ (INSERT OR IGNORE) vẫn khớp với các quan hệ mới trỏ tới nó.
    """
    digest = hashlib.sha256("\x1f".join((bucket,) + key).encode("utf-8", "replace")).hexdigest()
    size = 8
    while f"ev-{digest[:size]}" in used and size < len(digest):
        size += 4  # va chạm băm 32 bit (hiếm): kéo dài mã thay vì dùng lại mã của dòng khác
    return f"ev-{digest[:size]}"


def _dedupe(data: Dict[str, List[Dict[str, Any]]]) -> Dict[str, List[Dict[str, Any]]]:
    keys = {
        "observations": ("type", "value", "source"),
        "claims": ("claim_type", "value", "source"),
        "relationships": ("source_type", "source_value", "relation", "target_type", "target_value", "evidence_source"),
    }
    out: Dict[str, List[Dict[str, Any]]] = {}
    used_ids: Set[str] = set()
    val_to_ev_ids: Dict[str, List[str]] = {}

    for bucket, fields in keys.items():
        seen = set()
        rows = []
        for row in data.get(bucket) or []:
            key = tuple(str(row.get(field) or "").lower() for field in fields)
            if key in seen or not any(key):
                continue
            seen.add(key)
            if bucket in ("observations", "claims"):
                ev_id = str(row.get("evidence_id") or "").strip()
                if not ev_id or ev_id in used_ids:
                    ev_id = _evidence_id(bucket, key, used_ids)
                used_ids.add(ev_id)
                row["evidence_id"] = ev_id
                val_key = str(row.get("value") or "").strip().lower()
                if val_key:
                    val_to_ev_ids.setdefault(val_key, []).append(ev_id)
            rows.append(row)
        out[bucket] = rows

    # Link evidence_ids into relationships
    for rel in out.get("relationships") or []:
        s_val = str(rel.get("source_value") or "").strip().lower()
        t_val = str(rel.get("target_value") or "").strip().lower()
        linked = list(rel.get("evidence_ids") or [])
        for v in (s_val, t_val):
            for eid in val_to_ev_ids.get(v, []):
                if eid not in linked:
                    linked.append(eid)
        rel["evidence_ids"] = linked

    return out


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0
