"""Tên miền nạn nhân ransomware: chỉ bỏ tiền tố "www.", không bỏ các chữ "w" đầu tên.

`str.lstrip("www.")` bỏ MỌI ký tự w và dấu chấm ở đầu chứ không bỏ tiền tố: "walmart.com" thành "almart.com", "windows.net" thành "indows.net".
Tên miền sai đi vào danh sách theo dõi, thẻ nạn nhân và điểm pivot (bấm vào sẽ tra một tên miền khác).
"""
import pytest

import ransomware_monitor as rm


@pytest.mark.parametrize("value,expected", [
    ("https://www.walmart.com/path?q=1", "walmart.com"),
    ("http://walmart.com", "walmart.com"),
    ("walmart.com", "walmart.com"),
    ("WWW.Example.COM", "example.com"),
    ("www.example.com:8443/x", "example.com"),
    ("wwwtest.com", "wwwtest.com"),
    ("web.example.com", "web.example.com"),
    ("windows.net", "windows.net"),
    ("wordpress.org", "wordpress.org"),
    ("ww.example.com", "ww.example.com"),
    ("www.www.example.com", "www.example.com"),
    ("www.com", "www.com"),
    ("", ""),
])
def test_domain_from_url_only_drops_the_www_prefix(value, expected):
    assert rm._domain_from_url(value) == expected


def test_a_malformed_url_gives_an_empty_domain():
    assert rm._domain_from_url("http://[::1") == ""


def test_victim_domain_keeps_its_first_letters():
    victim = rm.normalize_victim({"post_title": "Walmart", "website": "https://www.walmart.com", "group_name": "akira", "id": "1"}, "test")
    assert victim["domain"] == "walmart.com"
    bare = rm.normalize_victim({"post_title": "Windows", "website": "windows.net", "group_name": "akira", "id": "2"}, "test")
    assert bare["domain"] == "windows.net"


def test_a_domain_watch_matches_a_victim_whose_name_starts_with_w():
    entry = {"type": "domain", "value": "walmart.com"}
    assert rm._watch_match(entry, {"domain": "walmart.com"}) == "domain"
    assert rm._watch_match(entry, {"website": "https://www.walmart.com"}) == "domain"
    assert rm._watch_match(entry, {"domain": "shop.walmart.com"}) == "domain"
    assert rm._watch_match(entry, {"domain": "almart.com"}) == ""
