"""Danh sách feed CTI chọn lọc (backend/data/cti_feeds.txt): mỗi mục là một địa chỉ https hợp lệ, không trùng, có danh mục; bản tin Zero Wire của Cloudflare Radar
(CVE nghiêm trọng trong phần mềm hướng Internet) nằm cùng nhóm với các nguồn nghiên cứu lỗ hổng và khai thác."""
import cti_config as cfg

ZERO_WIRE = "https://radar.cloudflare.com/security/zero-wire/rss"
VULN_CATEGORY = "Vulnerability / Exploitation Research"


def test_every_curated_feed_is_a_unique_https_url_with_a_category():
    feeds = cfg.curated_feeds()
    assert len(feeds) >= 40, "danh sách feed chọn lọc rỗng hoặc không đọc được"
    normalized = [feed["url"].lower().rstrip("/") for feed in feeds]
    duplicated = sorted({url for url in normalized if normalized.count(url) > 1})
    assert not duplicated, f"feed trùng: {duplicated}"
    for feed in feeds:
        assert feed["url"].startswith("https://") and not any(ch.isspace() for ch in feed["url"]), feed
        assert feed["category"], f"feed chưa có danh mục: {feed}"


def test_zero_wire_is_collected_with_the_vulnerability_research_feeds():
    by_url = {feed["url"]: feed for feed in cfg.curated_feeds()}
    assert by_url[ZERO_WIRE]["category"] == VULN_CATEGORY
    assert by_url[ZERO_WIRE]["name"] == "Cloudflare", "tên tạm hiện ở lần đồng bộ đầu, sau đó được thay bằng tiêu đề thật của feed"


def test_the_file_explains_that_the_zero_wire_url_was_not_verified_from_the_sandbox():
    """Ghi chú trong tệp là chỗ duy nhất người bảo trì biết mà kiểm tra địa chỉ này đầu tiên khi feed báo lỗi."""
    with open(cfg.curated_feeds_file(), encoding="utf-8") as handle:
        text = handle.read()
    assert "Zero Wire" in text and "could not be fetched" in text and "check that URL first" in text
