import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


secret = load("secret_scan", "secret-scan.py")
desync = load("desync_scan", "desync-scan.py")


def test_database_uri_credentials_are_detected():
    findings = secret.scan_text(
        "DATABASE_URL='postgresql://alice:s3cret@example.com/db'",
        "settings.py",
    )
    assert any(f["pattern"] == "PostgreSQL URI" for f in findings)


def test_secret_output_masks_value():
    findings = secret.scan_text(
        "api_key='ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890'",
        "settings.py",
    )
    assert findings
    assert "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890" not in findings[0]["match"]


def test_cl_te_is_ambiguity_not_two_confirmed_classes():
    raw = (
        b"POST / HTTP/1.1\r\n"
        b"Host: example.test\r\n"
        b"Content-Length: 4\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
    )
    result = desync.analyze_request(raw)
    assert result["classification"] == "cl-te-ambiguity"
    text = " ".join(result["issues"])
    assert "Tidak dapat mengklasifikasikan CL.TE atau TE.CL" in text


def test_duplicate_content_length_is_reported():
    raw = (
        b"POST / HTTP/1.1\r\nHost: x\r\n"
        b"Content-Length: 3\r\nContent-Length: 9\r\n\r\n"
    )
    result = desync.analyze_request(raw)
    assert result["classification"] == "cl-cl-ambiguity"
