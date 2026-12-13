/*
 * Tóm tắt đánh giá (verdict) cho một IOC từ các nguồn đã trả lời, kèm giải thích từng tín hiệu.
 *
 * Dự án chủ ý KHÔNG suy ra "độc hại/lành tính" ngầm từ một nguồn đơn lẻ: mỗi thẻ nhà cung cấp chỉ hiện dữ liệu
 * của chính nó. Bản tóm tắt này vì vậy luôn (1) liệt kê từng tín hiệu đóng góp, (2) ghi rõ đây là heuristic của
 * Metis chứ không phải kết luận của nhà cung cấp, (3) không coi "không thấy dấu hiệu" là lành tính.
 *
 * Cách kết hợp "noisy-OR": mỗi tín hiệu có mức p trong [0, 1] (đã gồm độ tin cậy của nhà cung cấp) và điểm chung
 * là 1 - Π(1 - p). Nhiều nguồn độc lập cùng báo thì điểm tăng dần; nguồn im lặng KHÔNG kéo điểm xuống (khác trung
 * bình có trọng số, vốn làm loãng một tín hiệu cứng như Feodo hay ThreatFox khi các nguồn khác chưa biết gì).
 *
 * Phần logic (compute) là hàm thuần, kiểm thử bằng `node --test`; phần DOM chỉ dựng banner bằng textContent.
 */
(function () {
    'use strict';

    // ── Ngưỡng và hệ số (heuristic, ghi rõ trong phần chi tiết của banner) ──
    const MALICIOUS_AT = 0.7;
    const SUSPICIOUS_AT = 0.35;
    const MIN_OBSERVED_FOR_CLEAR = 2; // cần ít nhất 2 nguồn đã trả lời mới dám nói "chưa thấy dấu hiệu"
    const MAX_TEXT = 140;
    const MAX_SCORE = 0.99; // heuristic không bao giờ hiện "1.00": đó là tuyên bố chắc chắn tuyệt đối mà Metis không đưa ra

    const VT_MAX_P = 0.95;
    const VT_FULL_AT = 6; // m + 0,5 * s >= 6 coi như bị phát hiện đầy đủ
    const VT_MIN_ENGINES = 5; // ít engine hơn thì không đủ để nói gì
    const ABUSE_MAX_P = 0.8;
    const THREATFOX_MAX_P = 0.9;
    const THREATFOX_HARD_CONFIDENCE = 75;
    const CRIMINALIP_MAX_P = 0.7;
    const CRIMINALIP_LEVELS = { safe: 0, low: 0.2, moderate: 0.5, dangerous: 0.85, critical: 1 };
    const FEODO_P = 0.95;
    const MALWAREBAZAAR_P = 0.95;
    const URLHAUS_ONLINE_P = 0.9;
    const URLHAUS_OFFLINE_P = 0.75;
    const GREYNOISE_MALICIOUS_P = 0.6;
    const GREYNOISE_NOISE_P = 0.15;
    const CIRCL_FLAG_P = 0.1; // KnownMalicious chỉ cho biết hash cũng có trong nguồn đó (ví dụ malshare.com); tệp lành tính phổ biến cũng mang cờ này
    const CIRCL_NEUTRAL_TRUST = 50; // hashlookup:trust = 50 nghĩa là CIRCL "chưa có ý kiến" (ví dụ chỉ có trong NSRL)
    const MHR_MAX_P = 0.9;
    const MHR_FULL_AT = 20; // 20% của hơn 30 CSDL chống virus (khoảng 6 engine) coi như bị phát hiện đầy đủ, ngang ngưỡng VirusTotal ở trên
    const PROTECTIVE_DNS_BLOCK_P = 0.6; // bộ giải DNS lọc mã độc của Cloudflare chặn tên miền: tín hiệu độc lập của một nhà cung cấp lớn, nhưng danh sách có thể báo nhầm nên một mình chỉ "Đáng ngờ"
    const RDAP_NEW_DOMAIN = [[7, 0.3], [30, 0.2], [90, 0.1]]; // [số ngày tối đa, p]: tên miền càng mới càng đáng chú ý, nhưng đều chỉ là tín hiệu yếu
    const RANSOMLOOK_SEEDING_P = 0.3; // đang là seeder của torrent rò rỉ ở lần quét gần nhất: đáng chú ý nhưng một mình chỉ là tín hiệu yếu (seedbox thuê, VPN dùng chung)
    const RANSOMLOOK_PAST_SEEDER_P = 0.15; // từng là seeder nhưng lần quét gần nhất không còn chia sẻ torrent nào
    const FEEDS_MAX_P = 0.9; // nhiều feed cùng báo cũng không vượt trần: các danh sách hay chung đầu vào và đều có thể báo nhầm
    const FEED_DECAY_FLOOR = 0.25; // một khớp đã suy giảm nhiều vẫn là lịch sử đáng ghi nhận nên không về 0
    const FEED_STALE_FACTOR = 0.5; // bản sao cục bộ đã quá hạn mà chưa được làm mới
    // Trọng số của MỘT khớp còn mới theo lớp feed. Không lớp nào "hard": feed công khai có thể báo nhầm, và lớp mạnh nhất (C2) một mình cũng chỉ ra "Đáng ngờ".
    const FEED_CLASS_P = { c2: 0.65, network: 0.6, phishing: 0.55, malware: 0.5, attack: 0.4, generic: 0.3, low: 0.2, context: 0 };

    const SUPPORTED_TYPES = ['ip', 'domain', 'url', 'hash'];

    const LEVELS = {
        malicious: 'Độc hại',
        suspicious: 'Đáng ngờ',
        weak: 'Tín hiệu yếu',
        benign_likely: 'Có thể lành tính',
        clear: 'Chưa thấy dấu hiệu',
        insufficient: 'Không đủ dữ liệu',
    };

    const STATE_ORDER = { hit: 0, benign: 1, clean: 2, nohit: 3, unknown: 4, error: 5 };

    // ── Tiện ích thuần ──
    const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

    function toNumber(v) {
        if (typeof v === 'number') return Number.isFinite(v) ? v : null;
        if (typeof v === 'string' && v.trim() !== '') {
            const n = Number(v);
            return Number.isFinite(n) ? n : null;
        }
        return null;
    }

    const clamp = (n, lo, hi) => Math.min(hi, Math.max(lo, n));

    function short(value, max) {
        const limit = max || MAX_TEXT;
        const s = String(value === null || value === undefined ? '' : value).replace(/\s+/g, ' ').trim();
        return s.length > limit ? `${s.slice(0, limit - 1)}…` : s;
    }

    // ── Đọc tín hiệu của từng nhà cung cấp. Cấu trúc đã đối chiếu với backend/intel_query.py. ──

    // VirusTotal trả nguyên JSON v3: data.attributes.last_analysis_stats.
    function readVirusTotal(raw) {
        const stats = raw.data && raw.data.attributes && raw.data.attributes.last_analysis_stats;
        if (!isObject(stats)) return { state: 'unknown', text: 'Chưa có kết quả phân tích' };
        const count = (key) => Math.max(0, toNumber(stats[key]) || 0);
        const malicious = count('malicious');
        const suspicious = count('suspicious');
        const total = malicious + suspicious + count('harmless') + count('undetected');
        if (total < VT_MIN_ENGINES) return { state: 'unknown', text: `Chỉ ${total} engine phản hồi` };
        if (malicious === 0 && suspicious === 0) return { state: 'clean', p: 0, text: `0/${total} engine báo độc hại` };
        const p = VT_MAX_P * Math.min(1, (malicious + 0.5 * suspicious) / VT_FULL_AT);
        return { state: 'hit', p, text: `${malicious}/${total} engine báo độc hại${suspicious ? `, ${suspicious} đáng ngờ` : ''}` };
    }

    // Feodo Tracker: { found: bool, malware, status, port } (chỉ có IP). Không có trong danh sách C2 là kết quả hẹp, không phải "sạch".
    function readFeodo(raw) {
        if (raw.found === true) {
            const detail = [short(raw.malware, 40) || 'botnet C2', short(raw.status, 20), raw.port ? `cổng ${short(raw.port, 6)}` : '']
                .filter(Boolean).join(', ');
            return { state: 'hit', p: FEODO_P, hard: true, text: `Có trong blocklist C2 Feodo: ${detail}` };
        }
        if (raw.found === false) return { state: 'nohit', text: 'Không có trong blocklist C2 Feodo' };
        return { state: 'unknown', text: 'Phản hồi không rõ' };
    }

    // ThreatFox: { query_status: 'ok'|'no_result'|..., data: [{ confidence_level, malware_printable, ... }] } (data có thể là chuỗi thông báo).
    function readThreatFox(raw) {
        const rows = Array.isArray(raw.data) ? raw.data.filter(isObject) : [];
        if (rows.length) {
            let best = null;
            let bestConfidence = null;
            for (const row of rows) {
                const confidence = toNumber(row.confidence_level);
                if (best === null || (confidence !== null && (bestConfidence === null || confidence > bestConfidence))) {
                    best = row;
                    bestConfidence = confidence;
                }
            }
            const malware = short(best.malware_printable || best.malware || best.threat_type, 50);
            const p = THREATFOX_MAX_P * clamp((bestConfidence === null ? 75 : bestConfidence) / 100, 0, 1);
            return {
                state: 'hit',
                p,
                hard: bestConfidence !== null && bestConfidence >= THREATFOX_HARD_CONFIDENCE,
                text: `${rows.length} IOC khớp${malware ? `: ${malware}` : ''}${bestConfidence !== null ? `, tin cậy ${Math.round(bestConfidence)}%` : ''}`,
            };
        }
        const status = String(raw.query_status || '').toLowerCase();
        if (status === 'no_result' || status === 'ok') return { state: 'nohit', text: 'Không có IOC khớp trong ThreatFox' };
        return { state: 'unknown', text: short(raw.query_status) || 'Phản hồi không rõ' };
    }

    // AbuseIPDB: { normalized: { score 0-100, total_reports, whitelist } }. Điểm là "abuse confidence" riêng của AbuseIPDB.
    function readAbuseIpdb(raw) {
        const n = raw.normalized;
        if (!isObject(n)) return { state: 'unknown', text: 'Chưa có dữ liệu chuẩn hóa' };
        if (n.whitelist === true) return { state: 'benign', p: 0, text: 'Nằm trong whitelist của AbuseIPDB' };
        const score = clamp(toNumber(n.score) || 0, 0, 100);
        const reports = Math.max(0, Math.round(toNumber(n.total_reports) || 0));
        if (score === 0) return { state: 'clean', p: 0, text: reports ? `${reports} báo cáo, điểm lạm dụng 0%` : 'Chưa có báo cáo lạm dụng' };
        return { state: 'hit', p: ABUSE_MAX_P * (score / 100), text: `Điểm lạm dụng ${Math.round(score)}%, ${reports} báo cáo` };
    }

    // GreyNoise Community: { classification: malicious|benign|unknown, noise, riot, name } hoặc { data: [], note } khi không có bản ghi.
    function readGreyNoise(raw) {
        const cls = String(raw.classification || '').toLowerCase();
        const name = short(raw.name, 40);
        if (cls === 'malicious') {
            return { state: 'hit', p: GREYNOISE_MALICIOUS_P, text: `Phân loại "malicious"${name ? ` (${name})` : ''}${raw.riot === true ? ', nhưng nằm trong RIOT' : ''}` };
        }
        if (cls === 'benign' || raw.riot === true) {
            return { state: 'benign', p: 0, text: raw.riot === true ? `RIOT: dịch vụ đã biết${name ? ` (${name})` : ''}` : `Phân loại "benign"${name ? ` (${name})` : ''}` };
        }
        if (raw.noise === true) return { state: 'hit', p: GREYNOISE_NOISE_P, text: 'Quét Internet diện rộng (noise), chưa phân loại' };
        if (cls || 'noise' in raw || 'riot' in raw) return { state: 'nohit', text: 'GreyNoise chưa thấy quét diện rộng' };
        return { state: 'nohit', text: short(raw.note, 80) || 'Không có bản ghi GreyNoise' };
    }

    // Criminal IP (đã chuẩn hóa ở backend): risk_level là Safe|Low|Moderate|Dangerous|Critical, hoặc rỗng khi không có dữ liệu.
    function readCriminalIp(raw) {
        const level = String(raw.risk_level || '').toLowerCase();
        if (!Object.prototype.hasOwnProperty.call(CRIMINALIP_LEVELS, level)) return { state: 'unknown', text: 'Chưa có mức rủi ro' };
        const label = short(raw.risk_level, 20);
        if (level === 'safe' || level === 'low') return { state: 'clean', p: 0, text: `Mức rủi ro ${label}` };
        return { state: 'hit', p: CRIMINALIP_MAX_P * CRIMINALIP_LEVELS[level], text: `Mức rủi ro ${label}` };
    }

    // MalwareBazaar (hash): query_status 'ok' kèm data[] nghĩa là mẫu có trong kho mã độc đã được kiểm duyệt.
    function readMalwareBazaar(raw) {
        const rows = Array.isArray(raw.data) ? raw.data.filter(isObject) : [];
        const status = String(raw.query_status || '').toLowerCase();
        if (status === 'ok' && rows.length) {
            const signature = short(rows[0].signature, 40);
            return { state: 'hit', p: MALWAREBAZAAR_P, hard: true, text: `Mẫu có trong MalwareBazaar${signature ? `: ${signature}` : ''}` };
        }
        if (status === 'hash_not_found' || status === 'no_results' || status === 'ok') return { state: 'nohit', text: 'Không có trong MalwareBazaar' };
        return { state: 'unknown', text: short(raw.query_status) || 'Phản hồi không rõ' };
    }

    // URLhaus (url): { status: online|offline|unknown, threat } khi có bản ghi, hoặc { data: [], note } khi không.
    function readUrlhaus(raw) {
        const status = String(raw.status || '').toLowerCase();
        const threat = short(raw.threat, 40);
        if (threat || status) {
            const online = status === 'online';
            return {
                state: 'hit',
                p: online ? URLHAUS_ONLINE_P : URLHAUS_OFFLINE_P,
                hard: online,
                text: `${threat || 'URL phát tán mã độc'}${status ? ` (${short(status, 12)})` : ''}`,
            };
        }
        if (Array.isArray(raw.data) && raw.data.length === 0) return { state: 'nohit', text: 'Không có bản ghi URLhaus' };
        return { state: 'unknown', text: 'Phản hồi không rõ' };
    }

    // CIRCL hashlookup (hash, đã chuẩn hóa ở backend): { found, trust 0-100|null, known_malicious, package_count }.
    // Chính dịch vụ nói một lần khớp không cho biết tệp có độc hại hay không, nên chỉ trust > 50 (nhiều nguồn tệp đã biết cùng có tệp) mới là tín hiệu
    // lành tính. Không có bản ghi, hoặc trust <= 50, KHÔNG phải bằng chứng gì: trả 'unknown' để không tính vào số nguồn đã quan sát.
    // KnownMalicious (ví dụ "malshare.com") chỉ cho biết hash cũng có trong nguồn đó và gắn cả vào tệp phổ biến lành tính (ảnh 1x1.gif, uptime.txt),
    // nên chỉ là tín hiệu yếu và chỉ khi tệp không phổ biến. Tên tệp và sản phẩm CIRCL trả về chỉ là một bản ghi ví dụ, nên không đưa vào tóm tắt.
    function readCirclHashlookup(raw) {
        if (raw.found === false) return { state: 'unknown', text: 'Không có trong CSDL tệp đã biết của CIRCL' };
        if (raw.found !== true) return { state: 'unknown', text: 'Phản hồi không rõ' };
        const flag = typeof raw.known_malicious === 'string' ? short(raw.known_malicious, 40) : '';
        const trust = toNumber(raw.trust);
        if (trust !== null && trust > CIRCL_NEUTRAL_TRUST) {
            const packages = Math.round(toNumber(raw.package_count) || 0);
            const detail = `Tệp đã biết, có ở nhiều nguồn, độ tin cậy ${Math.round(clamp(trust, 0, 100))}/100${packages > 1 ? `, nằm trong ${packages} gói` : ''}`;
            return { state: 'benign', p: 0, text: flag ? `${detail}; CIRCL ghi KnownMalicious: ${flag} (chỉ là tham chiếu)` : detail };
        }
        if (flag) return { state: 'hit', p: CIRCL_FLAG_P, text: `CIRCL ghi KnownMalicious: ${flag} (chỉ là tham chiếu tới nguồn đó)` };
        return { state: 'unknown', text: 'Có trong CSDL tệp đã biết nhưng CIRCL chưa có ý kiến' };
    }

    // Team Cymru MHR (hash MD5/SHA-1, đã chuẩn hóa ở backend): { found, detection_percent 0-100, last_seen ISO|'' } = % trong hơn 30 CSDL chống virus báo hash.
    // Mức p tăng theo tỷ lệ và KHÔNG đánh dấu "hard": trên dữ liệu thật MD5 của tệp rỗng có bản ghi 91% (từ 2015), nên tỷ lệ cao có thể là cảnh báo sai và
    // ngữ cảnh lành tính (CIRCL) phải hạ được nhãn xuống "đáng ngờ, trái chiều" thay vì bị ghi đè. Hash chưa có bản ghi là kết quả hẹp, không phải "sạch".
    function readCymruMhr(raw) {
        if (raw.found === false) return { state: 'nohit', text: 'Không có trong Malware Hash Registry của Team Cymru' };
        if (raw.found !== true) return { state: 'unknown', text: 'Phản hồi không rõ' };
        const pct = toNumber(raw.detection_percent);
        if (pct === null) return { state: 'unknown', text: 'Thiếu tỷ lệ phát hiện' };
        const percent = Math.round(clamp(pct, 0, 100));
        const seen = typeof raw.last_seen === 'string' && /^\d{4}-\d{2}-\d{2}/.test(raw.last_seen) ? raw.last_seen.slice(0, 10) : '';
        const detail = `${percent}% CSDL chống virus báo${seen ? `, thấy lần cuối ${seen}` : ''}`;
        if (percent === 0) return { state: 'clean', p: 0, text: `Có bản ghi nhưng 0% CSDL chống virus báo${seen ? `, thấy lần cuối ${seen}` : ''}` };
        return { state: 'hit', p: MHR_MAX_P * Math.min(1, percent / MHR_FULL_AT), text: detail };
    }

    // RDAP (tên miền, backend đã chuẩn hóa): { found, created ISO UTC|'', age_days?, status[] }. Tên miền MỚI đăng ký là dấu hiệu quen thuộc của phishing và hạ tầng C2, nhưng
    // nhiều tên miền hợp lệ cũng mới, nên p thấp (tối đa 0,3) và không bao giờ "hard": một mình nó chỉ ra "Tín hiệu yếu", cần nguồn khác đồng tình mới lên "đáng ngờ".
    // Tên miền CŨ không phải bằng chứng lành tính (kẻ tấn công cố ý mua tên miền đã cũ hoặc chiếm quyền một trang hợp pháp để vượt các bộ lọc tên miền mới; nhiều đuôi quốc gia không công bố ngày),
    // và tên chưa đăng ký có thể chỉ là tên DGA chưa dùng, nên các trường hợp đó trả 'unknown': vẫn hiện trong chi tiết nhưng không tính vào số nguồn đã quan sát,
    // tức là RDAP không bao giờ góp phần đưa nhãn lên "Chưa thấy dấu hiệu".
    function rdapAgeDays(raw) {
        const created = typeof raw.created === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(raw.created) ? Date.parse(raw.created) : NaN;
        if (!Number.isFinite(created)) return null;
        const days = Math.floor((Date.now() - created) / 86400000);
        if (days >= 0) return days;
        // Đồng hồ máy khách lệch (đang trước ngày đăng ký): tin con số backend đã tính lúc trả lời.
        const given = toNumber(raw.age_days);
        return given !== null && Number.isInteger(given) && given >= 0 ? given : null;
    }

    function readRdap(raw) {
        if (raw.found === false) {
            const why = {
                not_registered: 'Registry không có bản ghi: tên chưa đăng ký hoặc đã bị xóa',
                no_rdap_service: 'Đuôi tên miền này chưa có dịch vụ RDAP công khai',
                not_a_domain: 'Giá trị này không phải tên miền',
            };
            return { state: 'unknown', text: Object.prototype.hasOwnProperty.call(why, raw.reason) ? why[raw.reason] : 'Không có thông tin đăng ký' };
        }
        if (raw.found !== true) return { state: 'unknown', text: 'Phản hồi không rõ' };
        const held = Array.isArray(raw.status) && raw.status.some((s) => s === 'client hold' || s === 'server hold');
        const tail = held ? '; đang bị tạm ngưng (hold)' : '';
        const days = rdapAgeDays(raw);
        if (days === null) return { state: 'unknown', text: `Registry không công bố ngày đăng ký${tail}` };
        const day = typeof raw.created === 'string' && /^\d{4}-\d{2}-\d{2}/.test(raw.created) ? raw.created.slice(0, 10) : '';
        for (const [limit, p] of RDAP_NEW_DOMAIN) {
            if (days < limit) return { state: 'hit', p, text: `Tên miền mới đăng ký${day ? ` ${day}` : ''} (${days < 1 ? 'hôm nay' : `${days} ngày trước`})${tail}` };
        }
        const age = days >= 730 ? `${Math.floor(days / 365)} năm tuổi` : `${days} ngày tuổi`;
        return { state: 'unknown', text: `Đăng ký${day ? ` ${day}` : ''} (${age}); tuổi tên miền không phải bằng chứng lành tính${tail}` };
    }

    // Protective DNS (tên miền, backend đã chuẩn hóa): { verdict: 'blocked'|'not_blocked'|'inconclusive', blocked, basis, status }. Bị chặn là tín hiệu độc lập của một nhà cung cấp lớn,
    // nhưng danh sách có thể báo nhầm nên p vừa phải (0,6: một mình chỉ ra "Đáng ngờ", cần nguồn khác đồng tình mới lên "Độc hại") và không "hard". Không bị chặn chỉ là 'nohit', KHÔNG phải
    // bằng chứng lành tính (tên miền mới thường chưa vào danh sách); tên không tồn tại, "inconclusive" (chỉ có 0.0.0.0, không dấu hiệu chặn) và bỏ qua là 'unknown' nên không tính vào số nguồn đã quan sát.
    function readProtectiveDns(raw) {
        if (raw.skipped === true) return { state: 'unknown', text: 'Tên nội bộ không được gửi tới bộ giải công cộng' };
        if (raw.found === false && raw.reason === 'not_a_domain') return { state: 'unknown', text: 'Giá trị này không phải tên miền' };
        if (raw.verdict === 'blocked' && raw.blocked === true) {
            return { state: 'hit', p: PROTECTIVE_DNS_BLOCK_P, text: `Bộ giải DNS lọc mã độc của Cloudflare chặn tên miền này${raw.basis === 'extended_dns_error' ? ' (Extended DNS Error)' : ''}` };
        }
        if (raw.verdict === 'not_blocked') {
            return raw.status === 'NXDOMAIN'
                ? { state: 'unknown', text: 'Tên miền không tồn tại (NXDOMAIN) nên không có gì để chặn' }
                : { state: 'nohit', text: 'Bộ giải DNS lọc mã độc của Cloudflare không chặn tên miền này' };
        }
        if (raw.verdict === 'inconclusive') return { state: 'unknown', text: 'Bộ giải chỉ trả 0.0.0.0, không có dấu hiệu chặn rõ ràng' };
        return { state: 'unknown', text: 'Phản hồi không rõ' };
    }

    // RansomLook.io telemetry torrent (ip, backend đã chuẩn hóa): { found, seeding_torrents, seed_count, torrent_total, group_total, groups: [{group, seeding}] }.
    // Seeder là bên đang giữ và chia sẻ dữ liệu rò rỉ của nhóm ransomware: đáng chú ý nhưng chưa chắc chắn (seedbox đi thuê, VPN dùng chung, nhà nghiên cứu cũng có thể seed lại),
    // nên p thấp và KHÔNG "hard": một mình nó chỉ ra "Tín hiệu yếu". Chỉ thấy ở vai trò leecher (tải về) có thể là nhà nghiên cứu hay nhà báo nên không tính. Không thấy IP chỉ là kết quả hẹp
    // (trình thu thập của họ phủ một phần Internet): 'unknown', không phải "sạch", và không tính vào số nguồn đã quan sát.
    function readRansomLook(raw) {
        if (raw.skipped === true) return { state: 'unknown', text: 'IP không công khai nên không tra RansomLook.io' };
        if (raw.found === false) return { state: 'unknown', text: 'RansomLook.io chưa thấy IP này trong swarm torrent rò rỉ' };
        if (raw.found !== true) return { state: 'unknown', text: 'Phản hồi không rõ' };
        const count = (v) => Math.max(0, Math.round(toNumber(v) || 0));
        const seeding = count(raw.seeding_torrents);
        const groupTotal = count(raw.group_total);
        const names = (Array.isArray(raw.groups) ? raw.groups : []).filter((g) => isObject(g) && count(g.seeding) > 0).map((g) => short(g.group, 30)).filter(Boolean).slice(0, 3);
        if (seeding > 0) return { state: 'hit', p: RANSOMLOOK_SEEDING_P, text: `Đang là seeder của ${seeding} torrent rò rỉ (${groupTotal} nhóm ransomware${names.length ? `: ${names.join(', ')}` : ''})` };
        if (count(raw.seed_count) > 0) return { state: 'hit', p: RANSOMLOOK_PAST_SEEDER_P, text: `Từng là seeder ${count(raw.seed_count)} lần trong swarm torrent rò rỉ (${groupTotal} nhóm ransomware)` };
        return { state: 'unknown', text: `Thấy trong swarm của ${count(raw.torrent_total)} torrent rò rỉ (${groupTotal} nhóm ransomware), chỉ ở vai trò tải xuống` };
    }

    // Nguồn dựng sẵn của backend/feed_intel.py → lớp. Nguồn khác (luật ET Open, feed lấy từ danh mục cộng đồng) được xếp theo từ khóa trong tên nguồn và nhóm.
    const FEED_SOURCE_CLASS = {
        tor: 'context', spamhaus: 'network', c2intel: 'c2', threatbook_artex: 'c2', threatbook_csai: 'c2',
        destroylist: 'phishing', stevenblack: 'low', cins: 'attack', blocklist: 'attack',
    };
    // Áp lên chuỗi đã hạ chữ thường, chỉ còn chữ-số cách nhau bằng một dấu cách (ví dụ "et open emerging botcc"); thứ tự quan trọng, lớp đầu tiên khớp thắng.
    const FEED_CATEGORY_RULES = [
        ['context', /\btor\b|exit node|\bvpn\b|anonymi[sz]er/],
        ['c2', /botcc|botnet|\bc2\b|\bcnc\b|command and control/],
        ['network', /\bdrop\b|asndrop|hijack/],
        ['phishing', /phish|scam|fraud/],
        ['malware', /malware|ransom|trojan|stealer|loader|exploit kit|coinminer|worm|backdoor|compromised/],
        ['attack', /ciarmy|dshield|attack|brute|honeypot/],
        ['low', /adware|tracker|advert/],
    ];

    function feedClassOf(source, category) {
        if (Object.prototype.hasOwnProperty.call(FEED_SOURCE_CLASS, source)) return FEED_SOURCE_CLASS[source];
        const words = ` ${source} ${category}`.toLowerCase().replace(/[^a-z0-9]+/g, ' ');
        for (const [cls, pattern] of FEED_CATEGORY_RULES) {
            if (pattern.test(words)) return cls;
        }
        return source === 'et_open' ? 'low' : 'generic'; // luật IDS chung chỉ ngầm chỉ ra một địa chỉ (và quảng cáo/theo dõi không phải mã độc); feed chưa phân loại thì không rõ
    }

    // Hệ số suy giảm theo thời gian đọc từ dòng "Effective Confidence" ("NN/100" khi chưa giảm, "NN/100 (base MM, decayed over ...)" khi đã giảm) và cờ quá hạn từ "Data Freshness".
    function feedFreshness(row) {
        const text = typeof row['Effective Confidence'] === 'string' ? row['Effective Confidence'].trim() : '';
        const m = /^(\d{1,3})\/100 \(base (\d{1,3})\b/.exec(text);
        let decay = 1;
        if (m) {
            const effective = Number(m[1]);
            const base = Number(m[2]);
            if (base > 0 && effective < base) decay = clamp(effective / base, FEED_DECAY_FLOOR, 1);
        }
        const stale = typeof row['Data Freshness'] === 'string' && /^stale\b/i.test(row['Data Freshness'].trim());
        return { decay, stale };
    }

    // Nguồn uy tín = các feed cục bộ (backend/feed_intel.py): danh sách C2, mạng bị chiếm dụng (Spamhaus DROP), phishing, nguồn tấn công... Backend trả một khối cho mỗi khớp,
    // khóa là "<nguồn> (<nhóm>)" và thân gồm Value/Network/ASN/Confidence, "Effective Confidence" (độ tin cậy sau suy giảm theo tuổi) và "Data Freshness" (chỉ khi quá hạn);
    // không khớp thì { matches: [], note }. Trọng số theo lớp feed (FEED_CLASS_P), nhân hệ số suy giảm (sàn FEED_DECAY_FLOOR) và nhân đôi giảm khi dữ liệu quá hạn.
    // Mỗi NGUỒN chỉ tính một lần (khớp mạnh nhất), vì nhiều nhóm của cùng một nguồn (blocklist.de: ssh, mail, apache...) là cùng một quan sát; các nguồn khác nhau gộp theo
    // noisy-OR và bị chặn ở FEEDS_MAX_P. Không bao giờ "hard". Nút thoát Tor và ngữ cảnh tương tự chỉ được ghi nhận, không có trọng số. KHÔNG khớp feed nào là 'unknown', không phải
    // 'nohit': bản sao cục bộ có thể chưa đồng bộ (cài đặt mới) hoặc không phủ IOC này, nên nó không bao giờ góp vào số nguồn đã quan sát và không đưa nhãn tới "Chưa thấy dấu hiệu".
    function readReputationFeeds(raw) {
        const best = new Map(); // id nguồn → khớp mạnh nhất của nguồn đó
        for (const key of Object.keys(raw)) {
            if (key === 'matches' || key === 'note' || key === 'error' || !isObject(raw[key])) continue;
            const parts = /^(.+?)(?:\s*\(([^)]*)\))?$/.exec(key.trim());
            if (!parts) continue;
            const source = parts[1].trim().toLowerCase();
            const cls = feedClassOf(source, parts[2] || '');
            const { decay, stale } = feedFreshness(raw[key]);
            const entry = { name: short(key, 48), cls, p: FEED_CLASS_P[cls] * decay * (stale ? FEED_STALE_FACTOR : 1), decayed: decay < 1, stale };
            const current = best.get(source);
            if (!current || entry.p > current.p) best.set(source, entry);
        }
        const entries = Array.from(best.values());
        const scored = entries.filter((e) => e.cls !== 'context').sort((a, b) => b.p - a.p);
        if (!scored.length) {
            if (entries.length) return { state: 'unknown', text: `Khớp danh sách ngữ cảnh (${entries.slice(0, 3).map((e) => e.name).join(', ')}): không phải chỉ báo độc hại` };
            return { state: 'unknown', text: 'Không khớp feed cục bộ nào (bản sao cục bộ có thể chưa đồng bộ nên không coi là sạch)' };
        }
        let miss = 1;
        for (const e of scored) miss *= 1 - e.p;
        const notes = [scored.some((e) => e.decayed) ? 'đã suy giảm theo thời gian' : '', scored.some((e) => e.stale) ? 'dữ liệu cục bộ đã quá hạn' : ''].filter(Boolean);
        const names = scored.slice(0, 3).map((e) => e.name).join(', ');
        const more = scored.length > 3 ? ` và ${scored.length - 3} feed khác` : '';
        return {
            state: 'hit',
            p: Math.min(FEEDS_MAX_P, 1 - miss),
            text: `Khớp ${scored.length} feed cục bộ: ${names}${more}${notes.length ? ` (${notes.join('; ')})` : ''}`,
        };
    }

    // Thứ tự ở đây là thứ tự tie-break khi hiển thị.
    const PROVIDERS = [
        { id: 'feodotracker', label: 'Feodo Tracker', types: ['ip'], read: readFeodo },
        { id: 'malwarebazaar', label: 'MalwareBazaar', types: ['hash'], read: readMalwareBazaar },
        { id: 'urlhaus', label: 'URLhaus', types: ['url'], read: readUrlhaus },
        { id: 'threatfox', label: 'ThreatFox', types: ['ip', 'domain', 'url', 'hash'], read: readThreatFox },
        { id: 'virustotal', label: 'VirusTotal', types: ['ip', 'domain', 'url', 'hash'], read: readVirusTotal },
        { id: 'circl_hashlookup', label: 'CIRCL hashlookup', types: ['hash'], read: readCirclHashlookup },
        { id: 'cymru_mhr', label: 'Team Cymru MHR', types: ['hash'], read: readCymruMhr },
        { id: 'abuseipdb', label: 'AbuseIPDB', types: ['ip'], read: readAbuseIpdb },
        { id: 'greynoise', label: 'GreyNoise', types: ['ip'], read: readGreyNoise },
        { id: 'criminalip', label: 'Criminal IP', types: ['ip', 'domain'], read: readCriminalIp },
        { id: 'protective_dns', label: 'Protective DNS', types: ['domain'], read: readProtectiveDns },
        { id: 'reputation_feeds', label: 'Nguồn uy tín', types: ['ip', 'domain'], read: readReputationFeeds },
        { id: 'ransomlook', label: 'RansomLook.io', types: ['ip'], read: readRansomLook },
        { id: 'rdap', label: 'RDAP', types: ['domain'], read: readRdap },
    ];

    function readProvider(provider, raw) {
        if (!isObject(raw)) return { state: 'unknown', p: 0, text: 'Phản hồi không đọc được' };
        const error = typeof raw.error === 'string' ? raw.error.trim() : '';
        if (error) {
            // "Not Found" của VirusTotal nghĩa là chưa từng thấy IOC này, không phải lỗi.
            if (/not found|no record|no result/i.test(error)) return { state: 'unknown', p: 0, text: 'Chưa có bản ghi' };
            return { state: 'error', p: 0, text: short(error) };
        }
        let signal;
        try {
            signal = provider.read(raw);
        } catch (_) {
            signal = null;
        }
        if (!isObject(signal)) return { state: 'unknown', p: 0, text: 'Phản hồi không đọc được' };
        const state = Object.prototype.hasOwnProperty.call(STATE_ORDER, signal.state) ? signal.state : 'unknown';
        return {
            state,
            p: state === 'hit' ? clamp(toNumber(signal.p) || 0, 0, 1) : 0,
            hard: state === 'hit' && signal.hard === true,
            text: short(signal.text),
        };
    }

    // ── Kết hợp ──

    const MAX_CONTEXT_ITEMS = 8;

    // Mục ngữ cảnh hợp lệ phải có nhãn; mọi giá trị đều bị cắt ngắn vì chỉ hiển thị bằng textContent.
    function contextItems(list) {
        return (Array.isArray(list) ? list : [])
            .filter((item) => isObject(item) && item.label)
            .slice(0, MAX_CONTEXT_ITEMS)
            .map((item) => ({ id: short(item.id || 'context', 60), label: short(item.label, 60), text: short(item.text, 200) }));
    }

    /**
     * @param {object} results  Kết quả theo nhà cung cấp, ví dụ { type: 'ip', virustotal: {...}, feodotracker: {...} }
     * @param {{type?: string, benignContext?: Array<{id?: string, label: string, text?: string}>,
     *          infoContext?: Array<{id?: string, label: string, text?: string}>,
     *          suppressedContext?: Array<{id?: string, label: string}>}} [options]
     *        benignContext: ngữ cảnh lành tính từ nguồn ngoài (warninglist) cộng thêm vào các tín hiệu "lành tính" của nhà cung cấp.
     *        infoContext: ngữ cảnh trung tính (Tor, VPN, cloud, máy quét...): chỉ để hiển thị, KHÔNG tính vào điểm, nhãn hay số nguồn.
     *        suppressedContext: danh sách lành tính đã khớp nhưng bị loại (ví dụ tên miền phổ biến nhưng thuộc nền tảng hay bị lạm dụng).
     * @returns {null|object} null khi loại IOC không hỗ trợ hoặc chưa có tín hiệu lẫn ngữ cảnh nào.
     */
    function compute(results, options) {
        const opts = options || {};
        const src = isObject(results) ? results : {};
        const type = String(opts.type || src.type || '').toLowerCase();
        if (!SUPPORTED_TYPES.includes(type)) return null;

        const signals = [];
        PROVIDERS.forEach((provider, order) => {
            if (!provider.types.includes(type) || !Object.prototype.hasOwnProperty.call(src, provider.id)) return;
            const raw = src[provider.id];
            if (raw === null || raw === undefined) return;
            signals.push(Object.assign({ id: provider.id, label: provider.label, order }, readProvider(provider, raw)));
        });
        (Array.isArray(opts.benignContext) ? opts.benignContext : []).forEach((item, i) => {
            if (!isObject(item) || !item.label) return;
            signals.push({
                id: short(item.id || 'context', 40), label: short(item.label, 40), order: PROVIDERS.length + i,
                state: 'benign', p: 0, hard: false, text: short(item.text) || 'Khớp danh sách lành tính',
            });
        });
        const info = contextItems(opts.infoContext);
        const suppressed = contextItems(opts.suppressedContext);
        if (!signals.length && !info.length) return null;

        signals.sort((a, b) => (STATE_ORDER[a.state] - STATE_ORDER[b.state]) || (b.p - a.p) || (a.order - b.order));

        let miss = 1;
        let hard = false;
        let observed = 0;
        for (const s of signals) {
            if (s.state === 'hit') {
                miss *= 1 - s.p;
                hard = hard || s.hard;
            }
            if (s.state === 'hit' || s.state === 'benign' || s.state === 'clean' || s.state === 'nohit') observed += 1;
        }
        const score = Math.min(MAX_SCORE, Math.round((1 - miss) * 100) / 100);
        const hits = signals.filter((s) => s.state === 'hit');
        const benign = signals.filter((s) => s.state === 'benign');

        // Ngữ cảnh lành tính chặn nhãn ở "đáng ngờ" khi bằng chứng xấu mạnh, và chỉ bị vượt qua bởi tín hiệu cứng.
        let level;
        if (hard) level = 'malicious';
        else if (benign.length) level = score >= MALICIOUS_AT ? 'suspicious' : 'benign_likely';
        else if (score >= MALICIOUS_AT) level = 'malicious';
        else if (score >= SUSPICIOUS_AT) level = 'suspicious';
        else if (hits.length) level = 'weak';
        else if (observed >= MIN_OBSERVED_FOR_CLEAR) level = 'clear';
        else level = 'insufficient';
        const conflict = benign.length > 0 && hits.length > 0 && (hard || score >= SUSPICIOUS_AT);

        return {
            type,
            level,
            label: LEVELS[level],
            score,
            observed,
            total: signals.length,
            hard,
            conflict,
            signals,
            info,
            suppressed,
            summary: summarize(level, hits, benign, observed, conflict),
            stixVerdict: level === 'malicious' ? 'malicious' : (level === 'suspicious' ? 'suspicious' : 'unknown'),
        };
    }

    function summarize(level, hits, benign, observed, conflict) {
        const join = (list, n) => list.slice(0, n).map((s) => `${s.label}: ${s.text}`).join(' · ');
        let text;
        if (level === 'benign_likely') text = join(benign, 2);
        else if (hits.length) text = join(hits, 3);
        else if (level === 'clear') text = `${observed} nguồn đã trả lời, chưa nguồn nào báo dấu hiệu độc hại`;
        else text = observed ? `Mới có ${observed} nguồn trả lời, chưa đủ để đánh giá` : 'Chưa nguồn nào trả về dữ liệu dùng được';
        if (conflict && level === 'benign_likely') text += ` · Lưu ý: ${join(hits, 1)}`;
        else if (conflict) text += ` · Trái chiều: ${join(benign, 1)}`;
        return short(text, 320);
    }

    // ── DOM ──

    const resultStore = new WeakMap(); // wrapper → kết quả đã gộp theo nhà cung cấp
    const contextStore = new WeakMap(); // wrapper → { type, benign, info, suppressed } từ warninglist

    function record(wrapper, data) {
        if (!wrapper || !isObject(data)) return;
        resultStore.set(wrapper, Object.assign(resultStore.get(wrapper) || {}, data));
    }

    const objectsOnly = (list) => (Array.isArray(list) ? list.filter(isObject) : []);

    // Ngữ cảnh warninglist của một IOC: benign vào tín hiệu, info chỉ hiện chip, suppressed giải thích vì sao
    // một danh sách lành tính đã khớp nhưng không được dùng. `type` cho phép dựng banner khi chưa nguồn nào trả lời.
    function setContext(wrapper, context) {
        if (!wrapper) return;
        const c = isObject(context) ? context : {};
        contextStore.set(wrapper, {
            type: typeof c.type === 'string' ? c.type : '',
            benign: objectsOnly(c.benign),
            info: objectsOnly(c.info),
            suppressed: objectsOnly(c.suppressed),
        });
    }

    function setBenignContext(wrapper, items) {
        if (!wrapper) return;
        const current = contextStore.get(wrapper) || { type: '', benign: [], info: [], suppressed: [] };
        contextStore.set(wrapper, Object.assign({}, current, { benign: objectsOnly(items) }));
    }

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = text;
        return node;
    }

    function childWithClass(parent, className) {
        return Array.from(parent.children || []).find((c) => String(c.className || '').split(/\s+/).includes(className)) || null;
    }

    function signature(verdict) {
        return JSON.stringify([verdict.level, verdict.score, verdict.summary, verdict.observed, verdict.total,
            verdict.signals.map((s) => [s.id, s.state, s.p, s.text]),
            verdict.info.map((i) => [i.id, i.label, i.text]), verdict.suppressed.map((i) => [i.id, i.label])]);
    }

    function buildBanner(verdict, wasOpen) {
        const main = el('div', 'verdict-main');
        main.append(
            el('span', 'verdict-badge', verdict.label),
            el('span', 'verdict-summary', verdict.summary),
            el('span', 'verdict-meta', `Tóm tắt heuristic · ${verdict.observed}/${verdict.total} nguồn có dữ liệu`)
        );

        const parts = [main];
        if (verdict.info.length) {
            const row = el('div', 'verdict-context');
            row.append(el('span', 'verdict-context-title', 'Ngữ cảnh:'));
            for (const item of verdict.info) {
                const chip = el('span', 'verdict-chip', item.label);
                if (item.text) chip.setAttribute('title', item.text);
                row.append(chip);
            }
            parts.push(row);
        }

        const details = el('details', 'verdict-details');
        if (wasOpen) details.open = true;
        details.append(el('summary', 'verdict-toggle', 'Chi tiết tín hiệu'));
        const list = el('ul', 'verdict-signals');
        for (const s of verdict.signals) {
            const row = el('li', 'verdict-signal');
            row.dataset.state = s.state;
            row.append(
                el('span', 'verdict-signal-name', s.label),
                el('span', 'verdict-signal-text', s.text),
                el('span', 'verdict-signal-p', s.state === 'hit' ? s.p.toFixed(2) : '—')
            );
            list.append(row);
        }
        details.append(list);
        if (verdict.suppressed.length) {
            details.append(el('p', 'verdict-note',
                `Đã bỏ qua ${verdict.suppressed.map((i) => i.label).join(', ')}: giá trị này thuộc nhóm nền tảng hay bị lạm dụng, ` +
                'nên việc nằm trong danh sách phổ biến không còn là bằng chứng lành tính.'));
        }
        details.append(el('p', 'verdict-note',
            `Điểm kết hợp ${verdict.score.toFixed(2)} (độc hại từ ${MALICIOUS_AT.toFixed(2)}, đáng ngờ từ ${SUSPICIOUS_AT.toFixed(2)}). ` +
            'Đây là tóm tắt heuristic của Metis, không phải kết luận của nhà cung cấp. Nhiều nguồn độc lập cùng báo thì điểm tăng; ' +
            'nguồn không báo gì không kéo điểm xuống. "Chưa thấy dấu hiệu" không có nghĩa là lành tính, và nguồn lỗi hoặc chưa trả lời không được tính.'));
        parts.push(details);
        return parts;
    }

    // Banner nằm ngay dưới tiêu đề kết quả, trước thanh tab nguồn. Không dựng lại khi nội dung không đổi
    // (rebuildResultSubNav chạy rất thường xuyên) và giữ nguyên trạng thái mở/đóng của phần chi tiết.
    function renderBanner(wrapper, index, verdict) {
        let banner = childWithClass(wrapper, 'verdict-banner');
        if (!verdict) {
            if (banner) banner.remove();
            return;
        }
        if (!banner) {
            banner = el('section', 'verdict-banner');
            banner.id = `verdict-banner-${index}`;
            banner.setAttribute('aria-label', 'Tóm tắt đánh giá IOC');
            const header = childWithClass(wrapper, 'result-entry-header');
            if (header) wrapper.insertBefore(banner, header.nextSibling);
            else wrapper.prepend(banner);
        }
        const sig = signature(verdict);
        banner.dataset.level = verdict.level;
        if (banner.dataset.sig === sig) return;
        const previous = Array.from(banner.children || []).find((c) => String(c.className || '').split(/\s+/).includes('verdict-details'));
        banner.replaceChildren(...buildBanner(verdict, !!(previous && previous.open)));
        banner.dataset.sig = sig;
    }

    // Điền sẵn đánh giá cho hộp xuất STIX (người dùng vẫn đổi được).
    function syncExportVerdict(wrapper, verdict) {
        const header = childWithClass(wrapper, 'result-entry-header');
        const button = header && typeof header.querySelector === 'function' ? header.querySelector('[data-action="export-stix"]') : null;
        if (button) button.dataset.verdict = verdict ? verdict.stixVerdict : 'unknown';
    }

    // Đánh giá hiện tại của một kết quả (kèm ngữ cảnh warninglist nếu đã có) mà không đụng tới DOM:
    // Lịch sử tra cứu dùng để lưu kèm bản tóm tắt đúng với banner người dùng đã thấy.
    function peek(wrapper, options) {
        if (!wrapper) return null;
        const results = resultStore.get(wrapper) || {};
        const context = contextStore.get(wrapper) || {};
        return compute(results, {
            type: (options && options.type) || results.type || context.type || '',
            benignContext: context.benign || [],
            infoContext: context.info || [],
            suppressedContext: context.suppressed || [],
        });
    }

    function update(wrapper, index, options) {
        if (!wrapper) return null;
        const verdict = peek(wrapper, options);
        renderBanner(wrapper, index, verdict);
        syncExportVerdict(wrapper, verdict);
        return verdict;
    }

    window.MetisVerdict = {
        compute,
        record,
        setContext,
        setBenignContext,
        peek,
        update,
        LEVELS,
        // Nhà cung cấp có tham gia đánh giá và loại IOC mỗi nơi hiểu được (tra cứu hàng loạt chỉ hỏi những nguồn này).
        providers: Object.freeze(PROVIDERS.map((p) => Object.freeze({ id: p.id, label: p.label, types: Object.freeze(p.types.slice()) }))),
        thresholds: { malicious: MALICIOUS_AT, suspicious: SUSPICIOUS_AT, minObservedForClear: MIN_OBSERVED_FOR_CLEAR },
    };
})();
