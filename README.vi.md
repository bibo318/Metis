<p align="center">
  <img src="docs/brand/metis-banner.svg" alt="Metis, bàn làm việc tình báo mối đe dọa" width="100%">
</p>

<p align="center">
  <a href="https://github.com/bibo318/Metis/actions/workflows/ci.yml"><img src="https://github.com/bibo318/Metis/actions/workflows/ci.yml/badge.svg" alt="Trạng thái CI"></a>
</p>

<p align="center"><a href="README.md">English</a> · <b>Tiếng Việt</b></p>

# Metis

**Metis** là bàn làm việc tình báo mối đe dọa (threat intelligence) chạy ngay trên máy của bạn. Dán một địa chỉ IP, tên miền, URL hoặc mã băm tệp, Metis sẽ hỏi hơn năm mươi nguồn cùng lúc rồi đưa ra **một kết luận kèm lý do** thay vì một đống kết quả rời rạc. Từ cùng trang đó bạn có thể đi tiếp: săn hạ tầng của đối thủ, viết và thử quy tắc YARA, so sánh mẫu mã độc, mổ xẻ tệp nhị phân, theo dõi ransomware và các vụ rò rỉ, rồi chuyển kết quả sang SIEM dưới dạng STIX 2.1 hoặc câu truy vấn tìm kiếm.

> **Về nguồn gốc.** Metis là bản fork của [MANTIS](https://github.com/fareedfauzi/MANTIS) do [fareedfauzi](https://github.com/fareedfauzi) phát triển, phát hành theo giấy phép MIT. Bản fork đổi tên sản phẩm, thêm giao diện tiếng Việt (mặc định; một cú nhấp để chuyển sang tiếng Anh) và mở rộng các tính năng tra cứu, xuất dữ liệu và bảo mật. Xem [Ghi công và giấy phép](#ghi-công-và-giấy-phép) và [NOTICE.md](NOTICE.md).

![Một lượt tra cứu trong Metis: banner kết luận, thanh "đã thấy trong mạng", thanh phân tích AI và các thẻ nguồn](docs/screenshots/ioc-verdict.png)

*Tra cứu một địa chỉ dùng cho tài liệu, với câu trả lời mẫu của các nhà cung cấp: banner kết luận liệt kê từng tín hiệu đứng sau nó.*

[Điểm nổi bật](#điểm-nổi-bật) · [Xem nhanh giao diện](#xem-nhanh-giao-diện) · [Bắt đầu nhanh](#bắt-đầu-nhanh) · [Cấu hình](#cấu-hình) · [Nguồn tình báo](#nguồn-tình-báo) · [Chế độ máy chủ và bảo mật](#chế-độ-máy-chủ-và-bảo-mật) · [API](#api) · [Tài liệu](#tài-liệu) · [Phát triển](#phát-triển) · [Ghi công và giấy phép](#ghi-công-và-giấy-phép)

## Cái tên

**Μῆτις (Mêtis)** là nữ thần trí tuệ và lời khuyên khôn khéo trong thần thoại Hy Lạp, một nàng Oceanid, **người vợ đầu của Zeus** và **mẹ của Athena**. Người Hy Lạp dùng từ *mêtis* để chỉ trí thông minh thực tiễn: nhìn thấy toàn cảnh, tìm ra sợi chỉ xuyên qua nó và hành động đúng lúc. Đó cũng là việc của một bàn làm việc tình báo mối đe dọa, và biểu tượng nói lên điều ấy: một con mắt có mống mắt là hình xoắn ốc, sợi chỉ được lần theo vào tâm. [Bộ nhận diện](docs/brand/README.md) (bằng tiếng Anh) kể đầy đủ câu chuyện, bảng màu và các tệp.

## Điểm nổi bật

### Điều tra một chỉ số

- **Một lần tra cứu, nhiều nguồn.** Mã băm, tên miền, IP, URL, từ khóa và truy vấn hạ tầng, tự nhận dạng hoặc chọn tay. Metis hỏi song song các nguồn bạn chọn và hiển thị câu trả lời của từng nguồn trên một thẻ riêng, nên bạn luôn thấy từng nhà cung cấp thực sự nói gì.
- **Kết luận kiểm chứng được.** Banner phía trên các thẻ tóm tắt câu trả lời thành độc hại, đáng ngờ, tín hiệu yếu, có thể lành tính, chưa thấy dấu hiệu hoặc không đủ dữ liệu, và liệt kê từng tín hiệu cùng trọng số của nó. Đây là một phép đánh giá heuristic minh bạch chứ không phải kết luận của nhà cung cấp: các nguồn độc lập được gộp theo `1 - Π(1 - p)`, một nguồn bị lỗi không bao giờ được tính là câu trả lời "sạch", và "chưa thấy dấu hiệu" cần ít nhất hai nguồn đã trả lời.
- **Ngữ cảnh từ phía bạn.** [Warninglist](docs/ioc-lookup.md#warninglists-known-noise-context) cục bộ tách nhiễu đã biết (trình phân giải DNS, dải CDN, tên miền phổ biến) khỏi tín hiệu thật; [sighting](docs/ioc-lookup.md#sightings-seen-in-your-network) ghi lại việc một chỉ số đã xuất hiện trong mạng của bạn; [AI triage](docs/ioc-lookup.md#ai-triage-of-one-indicator) thêm một ý kiến thứ hai ngắn gọn, và hành động đề xuất luôn bị giới hạn trong phạm vi mà kết luận cho phép.
- **Nhiều chỉ số cùng lúc.** [Tra cứu hàng loạt](docs/ioc-lookup.md#bulk-lookup) (cửa sổ "Tra cứu nhiều IOC") nhận tối đa 50 chỉ số và cho một kết luận mỗi dòng, xuất được CSV, STIX và truy vấn cho SIEM.
- **Chuyển kết quả đi tiếp.** Gói STIX 2.1 mang theo kết luận, độ tin cậy và TLP; truy vấn tìm kiếm cho Splunk (SPL), Microsoft Defender XDR và Sentinel (KQL) và Elastic (KQL); lấy dữ liệu TAXII 2.1 như MITRE ATT&CK; nhập SBOM CycloneDX. Xem [Trao đổi tình báo](docs/ioc-lookup.md#intelligence-exchange-stix-taxii-sbom).

### Săn tìm và phân tích

- **Săn Cơ sở hạ tầng (Infrastructure Hunt).** Từ một điểm xuất phát (IP, tên miền, ASN, CIDR hoặc SHA-256 của chứng chỉ), lần theo JA4/JARM, chứng chỉ TLS, mã băm favicon và HTTP header, đối chiếu với hơn 1.000 playbook săn C2 đã được tuyển chọn (Cobalt Strike, Sliver, Havoc, Metasploit và nhiều loại khác) trên Shodan, Censys, FOFA, Netlas, URLScan, Silent Push, Driftnet, Validin và Etugen. GreyNoise lọc bỏ các máy quét; ứng viên được chấm điểm, vẽ thành đồ thị và có thể theo dõi theo lịch. [Hướng dẫn](docs/infra_hunting.md).
- **YARA.** Khám phá hơn 20.000 quy tắc trong các kho đi kèm, quét mẫu, viết, kiểm tra và thử quy tắc trong bàn làm việc, có AI hỗ trợ giải thích quy tắc và sửa lỗi.
- **Tương đồng (Similarity).** So sánh mẫu với các thực thể do bạn định nghĩa, dựa trên chuỗi, import, hàm, basic block và các đặc trưng IDA/Hex-Rays (tùy chọn).
- **Phòng thí nghiệm Phân tích Nhị phân AI.** Phân tích tĩnh mẫu PE, ELF, Mach-O và .NET qua IDA Pro hoặc Ghidra chạy headless, GoReSym và ILSpy; có AI đổi tên hàm, điều tra tự động (tùy chọn), không gian làm việc AI ngoại tuyến và báo cáo HTML, Markdown, PDF. Mẫu được nộp không bao giờ bị thực thi. [Hướng dẫn](docs/ai_binary_lab.md).
- **Mẫu.** Trình tải mẫu VirusTotal lấy tối đa 50 mã băm vào một thư mục hoặc một tệp ZIP mã hóa AES-256 (`infected`); VT LiveHunt quản lý bộ quy tắc Livehunt và tác vụ Retrohunt. [Hướng dẫn](docs/vt_bulk_downloader.md).

### Theo dõi bức tranh mối đe dọa

- **Tình báo Hôm nay** tổng hợp các bài viết CTI trong ngày, lỗ hổng đang bị khai thác, PoC, hoạt động ransomware và tín hiệu từ mạng xã hội, kèm bản tóm tắt AI (tùy chọn).
- **Tác nhân Đe dọa** và **Phần mềm Độc hại & Công cụ** cho duyệt hồ sơ từ MISP Galaxy, Microsoft, Tidal, các nhà cung cấp phần mềm giám sát, Malpedia và Kaspersky TIP.
- **Giám sát Ransomware** theo dõi nạn nhân, nhóm, xu hướng, thông điệp tống tiền và địa chỉ tiền mã hóa từ RansomLook, Ransomware.live và ThreatLabz.
- **Bài viết CTI**, **Tình báo Lỗ hổng** (PoC, CISA KEV, gói độc hại trên OSV và khung *Tín hiệu khai thác* phân biệt zero-day với n-day), **X Monitor**, **Giám sát Rò rỉ** và **Bộ công cụ Telegram** thu thập phần còn lại.
- **Theo dõi Phần mềm** giữ danh mục phần mềm bạn đang chạy (CSV hoặc SBOM CycloneDX), đối chiếu với dữ liệu CVE, KEV và EPSS rồi gửi cảnh báo tới Slack, Teams, Discord, ntfy hoặc một webhook.

### Chạy theo cách của bạn

- **Metis AI** làm việc trên bằng chứng bạn đã thu thập: trò chuyện, tóm tắt, đề xuất hướng pivot, một agent có giới hạn, rà soát quy kết và báo cáo vụ việc, luôn kèm kết quả gốc của nhà cung cấp. Dùng mô hình của riêng bạn: OpenAI và các API tương thích, Anthropic, Gemini, Azure OpenAI, Ollama và nhiều loại khác. [Hướng dẫn](docs/metis-ai.md).
- **Máy trạm hoặc máy chủ.** Mặc định là công cụ một người dùng, không cần đăng nhập; với `METIS_SERVER_MODE=1` là một dịch vụ dùng chung có phân quyền, khóa mã hóa theo từng người dùng, nhật ký kiểm toán và chặn SSRF. [Chi tiết](docs/server-mode.md).
- **Cầu nối agent.** Các công cụ HTTP chỉ-đọc, một máy chủ MCP và một công cụ dòng lệnh cho phép agent AI bên ngoài dùng Metis mà không cần giao diện. [Hợp đồng](docs/hermes_bridge/README.md).

```mermaid
flowchart LR
    classDef ui fill:#172033,stroke:#5b8cff,color:#ffffff
    classDef api fill:#332612,stroke:#f2b84b,color:#fff3d1
    classDef ai fill:#311547,stroke:#b76cff,color:#ffffff
    classDef data fill:#12332c,stroke:#2bd4a3,color:#dfffee
    classDef ext fill:#291b1b,stroke:#f87171,color:#ffe5e5

    Analyst["Phân tích viên"]:::ui --> UI["Giao diện trình duyệt<br/>frontend/"]:::ui
    UI --> API["Backend FastAPI<br/>backend/main.py"]:::api
    API --> Intel["Bộ điều hợp nhà cung cấp<br/>intel_query.py"]:::api
    API --> Engines["Công cụ cục bộ<br/>Săn hạ tầng, Phòng thí nghiệm nhị phân, YARA, Tương đồng, CTI, PoC, Ransomware, Telegram"]:::api
    API --> AI["Metis AI<br/>ai_service, ai_case_service, ai_triage"]:::ai
    Intel --> Providers["Nhà cung cấp thụ động<br/>VirusTotal, abuse.ch, OTX, Shodan, Censys, MISP và các nguồn khác"]:::ext
    AI --> Model["Nhà cung cấp AI của bạn"]:::ext
    Engines --> Data["Dữ liệu cục bộ<br/>backend/data: SQLite, quy tắc, danh mục, báo cáo"]:::data
    AI --> Data
```

## Xem nhanh giao diện

<table>
  <tr>
    <td width="50%" valign="top"><a href="docs/screenshots/home.png"><img src="docs/screenshots/home.png" alt="Trang chủ"></a><br><sub><b>Trang chủ.</b> Nhấn để vào; thanh bên mở các bàn làm việc.</sub></td>
    <td width="50%" valign="top"><a href="docs/screenshots/bulk-ioc.png"><img src="docs/screenshots/bulk-ioc.png" alt="Tra cứu hàng loạt"></a><br><sub><b>Tra cứu hàng loạt.</b> Một kết luận mỗi dòng, kèm số lần đã thấy trong mạng của bạn.</sub></td>
  </tr>
  <tr>
    <td width="50%" valign="top"><a href="docs/screenshots/history.png"><img src="docs/screenshots/history.png" alt="Lịch sử tra cứu"></a><br><sub><b>Lịch sử.</b> Các lần tra cứu trước, có chip kết luận, ô lọc và tra cứu lại.</sub></td>
    <td width="50%" valign="top"><a href="docs/screenshots/threat-actor.png"><img src="docs/screenshots/threat-actor.png" alt="Tác nhân Đe dọa"></a><br><sub><b>Tác nhân Đe dọa.</b> Hồ sơ MISP, Microsoft, Tidal, nhà cung cấp phần mềm giám sát và Kaspersky.</sub></td>
  </tr>
  <tr>
    <td width="50%" valign="top"><a href="docs/screenshots/yara-explorer.png"><img src="docs/screenshots/yara-explorer.png" alt="Khám phá Quy tắc YARA"></a><br><sub><b>Khám phá Quy tắc YARA.</b> 20.175 quy tắc từ năm kho.</sub></td>
    <td width="50%" valign="top"><a href="docs/screenshots/infra-hunt.png"><img src="docs/screenshots/infra-hunt.png" alt="Săn Cơ sở hạ tầng"></a><br><sub><b>Săn Cơ sở hạ tầng.</b> Điểm xuất phát, công cụ tìm kiếm và danh mục playbook C2.</sub></td>
  </tr>
</table>

Các ảnh chụp là giao diện tiếng Việt, ngôn ngữ mặc định; nút ngôn ngữ ở thanh tiêu đề chuyển sang tiếng Anh. Các chỉ số là giá trị dành cho tài liệu (địa chỉ RFC 5737 và tên miền `example`), còn câu trả lời của nhà cung cấp và của AI trên các trang tra cứu là dữ liệu mẫu, nên không có chỉ số hay khóa thật nào xuất hiện. Các trang Tác nhân Đe dọa, YARA và Săn Cơ sở hạ tầng hiển thị dữ liệu đi kèm kho mã. [Tham quan giao diện](docs/features.md) đi qua từng trang.

## Bắt đầu nhanh

### Yêu cầu

- Python 3.10 trở lên (CI chạy 3.12) và một trình duyệt hiện đại. Trình duyệt nền Chromium còn có thể ghi tệp mẫu tải về thẳng vào một thư mục.
- Không cần gì thêm để khởi động: các nguồn miễn phí và cục bộ chạy không cần khóa. Chỉ thêm khóa nhà cung cấp, IDA Pro hoặc Ghidra, GoReSym, ILSpy hay thông tin API Telegram cho những tính năng cần chúng.
- Vài gói trong `requirements.txt` (`yara-x`, `yara-python`, `py-tlsh`, `cryptg`, `headless-ida`) cần wheel dựng sẵn, trình biên dịch hoặc IDA Pro. Nếu `pip` dừng ở một gói trong số đó, hãy cài phần còn lại rồi quay lại sau: tính năng YARA cần `yara-x` hoặc `yara-python`, độ tương đồng TLSH cần `py-tlsh`, `cryptg` chỉ làm tải Telegram nhanh hơn và `headless-ida` phục vụ việc trích xuất đặc trưng tương đồng bằng IDA.

### Windows

```cmd
run.bat
```

`run.bat` kiểm tra Python đã nằm trong `PATH`, cài các thư viện còn thiếu, khởi động Metis tại `http://127.0.0.1:9999` và mở trình duyệt. Đặt `MANTIS_PORT` trước để dùng cổng khác:

```cmd
set MANTIS_PORT=8000
run.bat
```

Các cờ tùy chọn: `MANTIS_SKIP_DEPS=1` bỏ qua bước kiểm tra thư viện, `MANTIS_FORCE_DEPS=1` ép chạy `pip install -r requirements.txt`, `MANTIS_RELOAD=1` khởi động Uvicorn ở chế độ tự nạp lại cho việc phát triển và `MANTIS_YARA_STARTUP_BUILD=1` biên dịch các kho YARA cục bộ ngay khi khởi động.

### Linux

```bash
chmod +x start_linux.sh
./start_linux.sh
```

Script tạo và dùng `backend/venv`, cài thư viện khi `requirements.txt` thay đổi và khởi động Metis tại `http://127.0.0.1:8000`. FastAPI phục vụ cả API lẫn giao diện nên chỉ có một tiến trình và một cổng. `METIS_HOST` và `METIS_PORT` (hoặc `MANTIS_HOST` và `MANTIS_PORT`) đổi địa chỉ; chỉ gắn vào địa chỉ không phải localhost trong một mạng tin cậy hoặc ở [chế độ máy chủ](#chế-độ-máy-chủ-và-bảo-mật).

### Hệ điều hành bất kỳ

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn main:app --app-dir backend --host 127.0.0.1 --port 9999
```

Sau đó mở `http://127.0.0.1:9999`.

### Lần chạy đầu tiên

Metis tải dữ liệu tham chiếu ở chế độ nền: các cụm MISP Galaxy và chỉ mục PoC/KEV ngay lập tức, các warninglist sau vài giây, còn các gói quy tắc YARA Forge và Elastic lớn sau khoảng hai phút. Màn hình khởi động hiển thị tiến độ và bạn dùng được giao diện trong lúc chờ; các quy tắc và danh mục đi kèm kho mã sẽ phục vụ cho tới khi tải xong. Nhấn vào dòng "NHẤN ĐỂ BẮT ĐẦU" trên trang chủ để mở Tìm kiếm IOC.

## Cấu hình

Hầu hết thiết lập nằm trong giao diện, mục **Cài đặt**: **Khóa API** (khóa nhà cung cấp, lưu trong trình duyệt của bạn), **Nguồn cấp Đe dọa** (danh mục nguồn cấp và công tắc từng nguồn), **Kho lưu trữ GitHub** (các kho dùng cho tìm kiếm tình báo trên GitHub) và **Metis AI** (nhà cung cấp, mô hình, thời gian chờ và kiểm tra kết nối).

Thiết lập cho chính máy chủ là các biến môi trường, đọc từ shell hoặc từ tệp `.env` ở thư mục gốc dự án (chép `.env.example`; biến đã đặt sẵn trong shell thắng tệp, và giá trị rỗng bị bỏ qua). Những biến bạn có nhiều khả năng cần nhất:

| Biến | Công dụng |
|---|---|
| `MANTIS_PORT` | Cổng cho `run.bat` (mặc định 9999) và `start_linux.sh` (mặc định 8000). |
| `METIS_HOST`, `METIS_PORT` | Địa chỉ và cổng cho `start_linux.sh`; thắng `MANTIS_HOST` và `MANTIS_PORT`. |
| `METIS_SERVER_MODE` | `1` bật đăng nhập, phân quyền và nhật ký kiểm toán. |
| `METIS_ADMIN_USER`, `METIS_ADMIN_PASSWORD` | Quản trị viên đầu tiên ở chế độ máy chủ. Nếu không đặt mật khẩu, một mật khẩu ngẫu nhiên được in một lần trong console của máy chủ. |
| `METIS_SECRET_KEY` | Ký phiên và mã hóa các khóa đã lưu. Được tạo và ghi vào `.env` ở lần khởi động đầu; hãy sao lưu cùng với `backend/data/`. |
| `MANTIS_ALLOWED_ORIGINS` | Các origin trình duyệt được phép gọi API từ nguồn khác. |
| `METIS_HTTP_TIMEOUT` | Thời gian chờ HTTP đi ra, tính bằng giây, dạng `connect,read` (mặc định `10,60`). |
| `CRIMINALIP_API_KEY`, `SHODAN_API_KEY`, `GREYNOISE_API_KEY`, … | Khóa nhà cung cấp áp dụng cho mọi người dùng; danh sách đầy đủ nằm trong `.env.example`. |

Bảng đầy đủ, kèm giá trị mặc định, nằm trong [Chế độ máy chủ, kiểm soát truy cập và dữ liệu](docs/server-mode.md#environment-variables). Các thiết lập kế thừa từ MANTIS giữ nguyên tên `MANTIS_`; các thiết lập thuộc về Metis dùng `METIS_`.

## Nguồn tình báo

Metis kết hợp dữ liệu đi kèm kho mã, các tra cứu công khai không cần khóa và những nhà cung cấp cần khóa. Bạn chọn nguồn cho từng lần tra cứu ngay trên trang tìm kiếm. Các nguồn tham gia vào banner kết luận, và mỗi nguồn đóng góp gì, được mô tả trong [hướng dẫn tra cứu IOC](docs/ioc-lookup.md#the-result-page).

**Miễn phí hoặc cục bộ (không cần khóa):** kho bài viết CTI, MISP Galaxy, quy tắc YARA cục bộ (YARA Forge, Elastic, Malpedia, YARAify và quy tắc của riêng bạn), crt.sh, RIPEstat, SANS ISC, OpenPhish, PhishStats, ThreatMiner, ORKL, Malware.News, RansomLook.io (nguồn cấp rò rỉ ransomware và telemetry torrent cho biết một địa chỉ IP có đang chia sẻ dữ liệu bị rò rỉ hay không), thông điệp tống tiền của ThreatLabz, Common Crawl và Internet Archive, danh sách chặn C2 botnet của Feodo Tracker, cơ sở dữ liệu tệp đã biết CIRCL hashlookup, tra cứu hash mã độc đã biết Team Cymru MHR (chỉ dùng phi thương mại), tra cứu cổng mở và CVE của Shodan InternetDB (chỉ dùng phi thương mại), tra cứu đăng ký tên miền RDAP (nhà đăng ký, tuổi và trạng thái của tên miền), lịch sử phân giải DNS của Mnemonic Passive DNS (những tên từng trỏ về một địa chỉ IP và nơi một tên miền từng phân giải về), tra cứu DNS và xác thực email (bản ghi DNS hiện tại của một tên miền cùng thiết lập SPF, DMARC, MTA-STS, đọc qua bộ phân giải DNS-over-HTTPS công khai), tra cứu Protective DNS (bộ phân giải DNS chặn mã độc của Cloudflare có từ chối phân giải một tên miền hay không), tín hiệu khai thác CVE (CISA SSVC qua CVE Services, cờ khai thác của Microsoft và sighting của CIRCL, đọc cùng dữ liệu KEV, EPSS và PoC cục bộ để phân biệt zero-day với n-day), cùng các chỉ mục PoC, KEV và OSV cục bộ, nguồn cấp rò rỉ dữ liệu, cơ sở dữ liệu Telegram và bộ đệm X Monitor.

**Cần khóa:** VirusTotal, abuse.ch (ThreatFox, MalwareBazaar, URLhaus, YARAify), AlienVault OTX, AbuseIPDB, Criminal IP, URLScan.io, Hatching Triage, Hybrid Analysis, MalShare, Kaspersky TIP, CyberBriefing, Shodan, Censys, Silent Push, Driftnet, Netlas, ZoomEye, Validin, Pulsedive, FOFA, DNSDumpster, GreyNoise, LeakIX, ThreatBook, Etugen, Ransomware.live PRO, GitHub, Twitter/X qua TwitterAPI.io, RecentBreaches, DataBreach.watch, Leak-Lookup và máy chủ MISP của riêng bạn.

## Chế độ máy chủ và bảo mật

- **Chế độ máy trạm** (mặc định) không có đăng nhập: mọi yêu cầu được coi là của quản trị viên cục bộ. Hãy giữ nó ở `127.0.0.1`.
- **Chế độ máy chủ** (`METIS_SERVER_MODE=1`) dành cho một máy dùng chung. Mọi route API đều cần mã phiên (hiệu lực 7 ngày), trừ chính trang giao diện, route đăng nhập và hai route trạng thái khởi động. Các vai trò là `viewer` (đọc và tra cứu), `analyst` (thêm: thay đổi dữ liệu, nhập, quét) và `admin` (người dùng, công tắc nguồn cấp, máy chủ TAXII, nhật ký kiểm toán). Đăng nhập sai bị giới hạn theo từng người dùng và từng địa chỉ, khóa nhà cung cấp lưu trong tài khoản được mã hóa khi lưu bằng AES-GCM, và tài liệu API tương tác bị tắt trừ khi đặt `METIS_ENABLE_DOCS=1`.
- **Máy chủ không bao giờ thay người dùng chạm vào mạng nội bộ của bạn.** URL MISP hoặc URL nguồn cấp CTI do người dùng chọn phải phân giải ra địa chỉ công cộng, kể cả qua các lần chuyển hướng, và địa chỉ được kiểm tra lại lúc thiết lập kết nối (chống DNS rebinding). Mọi thứ đọc đĩa của máy chủ hoặc chạy một chương trình đều chỉ dành cho quản trị viên.
- **Nhật ký kiểm toán.** Chế độ máy chủ ghi lại đăng nhập, mọi thay đổi, yêu cầu bị từ chối và một số lần đọc nhạy cảm vào `backend/data/audit.db`, không bao giờ ghi nội dung yêu cầu hay khóa. Quản trị viên đọc nó từ menu người dùng hoặc tại `GET /api/admin/audit`.
- **Thụ động theo thiết kế.** Tra cứu chỉ đọc dữ liệu công khai và dữ liệu nhà cung cấp; chính sách pivot của AI từ chối các pivot gây ồn hoặc quá rộng; Phòng thí nghiệm Nhị phân chỉ phân tích tĩnh và không bao giờ thực thi mẫu. Một số tính năng vẫn liên hệ dịch vụ bên ngoài, như API nhà cung cấp, Telegram và nhà cung cấp AI bạn cấu hình.
- Hãy đặt bản triển khai dùng chung sau HTTPS và đặt `MANTIS_ALLOWED_ORIGINS`.

Quy tắc đầy đủ, gồm mọi biến môi trường, nằm trong [Chế độ máy chủ, kiểm soát truy cập và dữ liệu](docs/server-mode.md).

## API

Mọi tính năng của giao diện đều là một route HTTP dưới `/api/`. Ở chế độ máy trạm không cần thông tin xác thực:

```bash
curl -s -X POST http://127.0.0.1:9999/api/query/ip \
  -H "Content-Type: application/json" \
  -d '{"indicator": "203.0.113.66", "sources": ["feodotracker"]}'
```

FastAPI cung cấp tài liệu tương tác tại `/docs` (ở chế độ máy chủ chỉ khi đặt `METIS_ENABLE_DOCS=1`). [Tài liệu tham chiếu API](docs/api.md) liệt kê các họ route, cách đăng nhập và cách gửi mã phiên ở chế độ máy chủ.

## Tài liệu

Các hướng dẫn trong thư mục `docs/` được viết bằng tiếng Anh.

| Hướng dẫn | Nội dung |
|---|---|
| [Tham quan giao diện](docs/features.md) | Từng trang của thanh bên, theo thứ tự. |
| [Hướng dẫn tra cứu IOC](docs/ioc-lookup.md) | Banner kết luận, warninglist, sighting, tra cứu hàng loạt, AI triage, lịch sử, STIX 2.1, truy vấn săn tìm cho SIEM, TAXII và nhập SBOM. |
| [Metis AI](docs/metis-ai.md) | Cài đặt mô hình, các khả năng, quy trình vụ việc AEAD, xuất không gian làm việc AI và sổ đăng ký pivot. |
| [Chế độ máy chủ, kiểm soát truy cập và dữ liệu](docs/server-mode.md) | Vai trò, nhật ký kiểm toán, chặn SSRF, mọi biến môi trường, dữ liệu lúc chạy và lưu ý an toàn. |
| [Tài liệu tham chiếu API](docs/api.md) | Các họ route và cách gọi chúng. |
| [Săn Cơ sở hạ tầng](docs/infra_hunting.md) | Đặc trưng điểm xuất phát, danh mục playbook C2, tương quan, chấm điểm, đồ thị và giám sát theo lịch. |
| [Phòng thí nghiệm Phân tích Nhị phân AI](docs/ai_binary_lab.md) | Dịch ngược mã gốc và .NET, backend IDA Pro và Ghidra, GoReSym, ILSpy và không gian làm việc AI. |
| [Trình tải mẫu hàng loạt VirusTotal](docs/vt_bulk_downloader.md) | Tải theo lô bằng mã băm, ghi thẳng vào thư mục và ZIP mã hóa. |
| [Hợp đồng Hermes Bridge](docs/hermes_bridge/README.md) | Tích hợp agent: công cụ HTTP, máy chủ MCP và công cụ dòng lệnh. |
| [Bộ nhận diện](docs/brand/README.md) | Câu chuyện về cái tên, biểu tượng, bảng màu và cách tạo lại các ảnh. |
| [Ghi chú cho người bảo trì](docs/maintainers.md) | Kiến trúc, cấu trúc dự án, các module backend, kiểm thử và những quy tắc mà các phần khó thấy dựa vào. |

## Phát triển

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest
ruff check .
```

- `python -m pytest` chạy các bài kiểm thử đơn vị, API, tài liệu và giao diện trong `tests/`. Các bài JavaScript cần Node.js 20 trở lên và tự bỏ qua khi thiếu nó; các bài điều khiển một trình duyệt thật còn cần Playwright với Chromium.
- Các bài kiểm thử không bao giờ đọc `.env` của bạn, và việc import `backend/main.py` tạo các tệp SQLite trong `backend/data/`, thư mục mà git bỏ qua.
- `ruff check .` chỉ báo lỗi cú pháp, tên chưa định nghĩa và import bị định nghĩa lại, và một bài kiểm thử cũng chạy nó, nên một `NameError` mới sẽ làm bộ kiểm thử đỏ.
- `tests/js/lint.test.js` chạy ESLint trên các script giao diện và các bài kiểm thử JavaScript (tên chưa khai báo, khóa trùng, hàm khai báo lại, mã không chạy tới); nó tự bỏ qua khi chưa cài `eslint` và `globals@13`, như ở CI.
- `.github/workflows/ci.yml` chạy ở mỗi lần push và pull request: một job cài các gói Python rồi chạy `ruff check .` và `pytest`; job thứ hai chạy các bài kiểm thử trình duyệt trên Chromium và bước kiểm tra ESLint.

[Ghi chú cho người bảo trì](docs/maintainers.md) mô tả cấu trúc dự án, các module backend và những quy tắc cần giữ khi bạn đổi logic kết luận, nhật ký kiểm toán, kho lịch sử hay cách mở báo cáo.

## Ghi công và giấy phép

Metis là bản fork của **[MANTIS](https://github.com/fareedfauzi/MANTIS)** (Multi-source Analysis and Threat Intelligence Search) do **[fareedfauzi](https://github.com/fareedfauzi)** phát triển. Công trình gốc là nền tảng của mọi thứ ở trên; bản quyền và ghi công của nó được giữ nguyên theo yêu cầu của giấy phép, xem [NOTICE.md](NOTICE.md). Thay đổi trong bản fork này: tên và bộ nhận diện Metis, giao diện tiếng Việt, cùng các nâng cấp về tra cứu, bảo mật và xuất dữ liệu được mô tả trong README này.

Metis phát hành theo [giấy phép MIT](LICENSE).

Metis dựa trên dữ liệu và dịch vụ công khai: MISP galaxy và warninglist, các quy tắc YARA Forge, Elastic và Malpedia, abuse.ch, ORKL, RansomLook, Ransomware.live và nhiều nguồn khác. Mỗi nguồn giữ điều khoản sử dụng riêng của nó, và điều khoản đó cũng áp dụng cho dữ liệu bạn truy vấn qua Metis. Chữ trên logo dùng các phông Cinzel, GFS Didot và Inter theo giấy phép SIL Open Font License; xem [bộ nhận diện](docs/brand/README.md).
