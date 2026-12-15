"""Web front end: submit, poll, download; secrets never on disk; cleanup."""
import json
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from mulitaminer.models import RunResult, VulnRecord
from mulitaminer.scanner_engine import all_scanners
from mulitaminer.web import jobs
from mulitaminer.web.app import ESTIMATES_PER_HOUR, create_app

PDF = b"%PDF-1.4 fake report body"
KEY = "sk-super-secret-key-123"
FINDING = b"SMTP too long line on 127.0.0.1"


def fake_run(config, client=None, run_dir=None, doc=None, progress=None):
    """Stand-in for pipeline.run: emits progress and writes every download."""
    import logging
    assert config.formats == jobs.EXPORTS
    assert config.input_path.read_bytes() == PDF   # the worker decrypts the upload for the run
    logging.getLogger("mulitaminer.pipeline").info("Segmented 3 finding blocks")
    progress.stage("reading")
    progress.segmented(3)
    progress.chunk_done(3, 3)
    run_dir.mkdir(parents=True, exist_ok=True)
    for filename, _ in jobs.DOWNLOADS.values():
        (run_dir / filename).write_bytes(FINDING)
    (run_dir / "run.log").write_bytes(FINDING)
    return RunResult(records=[], duration_s=1.5, block_count=3), run_dir


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(jobs, "pipeline_run", fake_run)
    app = create_app(data_dir=tmp_path, models=["deepseek", "qwen2.5-1.5b"], rate_per_hour=1000)
    with TestClient(app) as c:
        yield c


UPLOAD_NAME = "acme-corp internal scan (final).pdf"   # says whose network it is


def submit(client, **overrides):
    data = {"scanner": "openvas", "model": "deepseek", "api_key": KEY} | overrides
    return client.post("/jobs", data=data, files={"report": (UPLOAD_NAME, PDF, "application/pdf")},
                       follow_redirects=False)


def token_of(response) -> str:
    return response.headers["location"].rsplit("/", 1)[1]


def wait_done(client, token, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        status = client.get(f"/api/jobs/{token}").json()
        if status["status"] in ("done", "failed"):
            return status
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def test_submit_poll_download(client, tmp_path):
    r = submit(client)
    assert r.status_code == 303
    token = token_of(r)
    status = wait_done(client, token)
    assert status["status"] == "done"
    assert status["done_blocks"] == 3 and status["total_blocks"] == 3
    assert any("Segmented 3 finding blocks" in line for line in status["log"])
    assert "Segmented 3 finding blocks" in client.get(f"/jobs/{token}").text
    for slug, (filename, _) in jobs.DOWNLOADS.items():
        r = client.get(f"/jobs/{token}/download/{slug}")
        assert r.content == FINDING, slug
        suffix = filename.split("results", 1)[1]
        assert f'filename="openvas-acme-corp_internal_scan_final{suffix}"' in r.headers["content-disposition"]
    assert client.get(f"/jobs/{token}/download/pdf").status_code == 404
    assert client.get(f"/jobs/{jobs.job_id(token)}").status_code == 404   # the id alone opens nothing


def test_secrets_and_content_never_on_disk_in_clear(client, tmp_path, caplog):
    token = token_of(submit(client))
    wait_done(client, token)
    job_dir = tmp_path / "jobs" / jobs.job_id(token)
    for path in job_dir.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert KEY.encode() not in data, path
            assert PDF not in data and FINDING not in data, path
            assert token.encode() not in data and b"acme" not in data, path
    assert KEY not in caplog.text and token not in caplog.text
    job = client.app.state.store.get(jobs.job_id(token))
    assert job.api_key is None and job.cipher is None


def test_validation_creates_no_job(client, tmp_path):
    assert submit(client, api_key="").status_code == 400
    r = client.post("/jobs", data={"scanner": "openvas", "model": "deepseek", "api_key": KEY},
                    files={"report": ("r.pdf", b"not a pdf", "application/pdf")})
    assert r.status_code == 400
    assert submit(client, scanner="nope").status_code == 400
    assert submit(client, model="haiku").status_code == 400   # not in the allowed list
    assert list((tmp_path / "jobs").iterdir()) == []


def test_local_model_needs_no_key(client):
    assert submit(client, model="qwen2.5-1.5b", api_key="").status_code == 303


def test_custom_profile(client, tmp_path):
    cfg = {"key": "mine", "model": "m", "base_url": "https://x.example/v1",
           "context_window": 1000, "max_output_tokens": 100}
    r = submit(client, model="custom", profile_json=json.dumps(cfg))
    assert r.status_code == 303
    token = token_of(r)
    assert wait_done(client, token)["status"] == "done"
    meta = json.loads((tmp_path / "jobs" / jobs.job_id(token) / "job.json").read_text())
    assert meta["profile_json"] == cfg
    bad = submit(client, model="custom", profile_json=json.dumps(cfg | {"api_key_env": "X"}))
    assert bad.status_code == 400
    assert submit(client, model="custom", profile_json="{nope").status_code == 400


def test_custom_profile_rejects_private_hosts_on_public_site(client, tmp_path, monkeypatch):
    for url in ("http://127.0.0.1:11434/v1", "http://localhost:8000/v1", "http://10.0.0.5/v1",
                "http://169.254.169.254/v1", "ftp://x.example/v1"):
        cfg = {"key": "m", "model": "m", "base_url": url, "context_window": 1000, "max_output_tokens": 100}
        assert submit(client, model="custom", profile_json=json.dumps(cfg)).status_code == 400, url
    monkeypatch.setattr(jobs, "pipeline_run", fake_run)
    with TestClient(create_app(data_dir=tmp_path / "local", models=["deepseek"], allow_private=True)) as c:
        cfg = {"key": "m", "model": "m", "base_url": "http://localhost:11434/v1",
               "context_window": 1000, "max_output_tokens": 100}
        assert submit(c, model="custom", profile_json=json.dumps(cfg), api_key="").status_code == 303


def test_custom_profile_numbers_are_bounded(client):
    base = {"key": "m", "model": "m", "base_url": "https://x.example/v1",
            "context_window": 1000, "max_output_tokens": 100}
    for bad in ({"request_timeout_s": 10_000_000}, {"max_output_tokens": 0},
                {"context_window": "lots"}, {"request_timeout_s": True}):
        assert submit(client, model="custom", profile_json=json.dumps(base | bad)).status_code == 400, bad
    assert submit(client, model="custom", profile_json=json.dumps(base | {"request_timeout_s": 60})).status_code == 303


def test_custom_profile_pins_the_vetted_address(monkeypatch):
    """The job connects to the address checked at submit time, with the
    original host for TLS and the Host header, whatever DNS says later."""
    cfg = {"key": "m", "model": "m", "base_url": "https://api.x.example/v1",
           "context_window": 1000, "max_output_tokens": 100}
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: [
        (socket.AF_INET6, 1, 6, "", ("2606:2800::1", 443, 0, 0)),
        (socket.AF_INET, 1, 6, "", ("93.184.216.34", 443))])
    assert jobs._resolve("api.x.example") == ["93.184.216.34", "2606:2800::1"]   # IPv4 first
    profile, pin = jobs.custom_profile(cfg, KEY)
    assert pin == "93.184.216.34"
    monkeypatch.setattr(jobs, "_resolve", lambda host: ["93.184.216.34", "10.0.0.5"])
    with pytest.raises(ValueError):
        jobs.custom_profile(cfg, KEY)
    assert jobs.custom_profile(cfg, KEY, allow_private=True)[1] is None

    seen = {}

    def fake_handle(self, request):
        seen.update(url=str(request.url), host=request.headers["host"],
                    sni=request.extensions.get("sni_hostname"))
        return httpx.Response(200)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", fake_handle)
    with httpx.Client(transport=jobs.PinnedTransport("api.x.example", pin)) as c:
        assert c.get("https://api.x.example/v1/models").status_code == 200
    assert seen == {"url": "https://93.184.216.34/v1/models", "host": "api.x.example",
                    "sni": "api.x.example"}


def test_job_time_limit_stops_the_run(tmp_path, monkeypatch):
    monkeypatch.setattr(jobs, "pipeline_run", fake_run)
    app = create_app(data_dir=tmp_path, models=["deepseek"], rate_per_hour=1000, job_max_min=1e-9)
    with TestClient(app) as c:
        status = wait_done(c, token_of(submit(c)))
    assert status["status"] == "failed"
    assert "longer than this server allows" in status["error"]


def test_csp_nonce_covers_the_inline_scripts(client):
    r = client.get("/app")
    csp = r.headers["content-security-policy"]
    nonce = re.search(r"'nonce-([^']+)'", csp).group(1)
    assert f'<script nonce="{nonce}">' in r.text
    assert "unsafe-inline" not in csp.split("style-src")[0]
    assert client.get("/app").headers["content-security-policy"] != csp   # fresh per response


def test_failed_run_reports_message(client, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError(f"provider said no to {KEY}")
    monkeypatch.setattr(jobs, "pipeline_run", boom)
    token = token_of(submit(client))
    status = wait_done(client, token)
    assert status["status"] == "failed"
    assert KEY not in status["error"]
    assert client.get(f"/jobs/{token}/download/xlsx").status_code == 404


def test_purge_keeps_recent_jobs(tmp_path):
    store = jobs.JobStore(tmp_path)
    old, _ = store.create(PDF, "openvas", "deepseek", None, None)
    new, _ = store.create(PDF, "openvas", "deepseek", None, None)
    for job, hours in ((old, 25), (new, 1)):
        job.status = "done"
        job.finished_at = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        store.save(job)
    assert store.purge_older_than(24) == 1
    assert store.get(old.id) is None and not store.job_dir(old.id).exists()
    assert store.get(new.id) is not None


def test_restart_fails_unfinished_jobs_and_shreds_plaintext(tmp_path):
    store = jobs.JobStore(tmp_path)
    job, _ = store.create(PDF, "openvas", "deepseek", None, None)
    (store.job_dir(job.id) / "input.pdf").write_bytes(PDF)   # as if cut mid-run
    store2 = jobs.JobStore(tmp_path)
    store2.load()
    assert store2.get(job.id).status == "failed"
    assert "restarted" in store2.get(job.id).error
    assert not (store.job_dir(job.id) / "input.pdf").exists()
    assert (store.job_dir(job.id) / "input.pdf.enc").exists()


def test_run_dir_becomes_one_archive(client, tmp_path):
    token = token_of(submit(client))
    wait_done(client, token)
    job_dir = tmp_path / "jobs" / jobs.job_id(token)
    assert sorted(p.name for p in job_dir.iterdir()) == ["input.pdf.enc", "job.json", "name.enc", "results.tar.enc"]


def test_plaintext_never_written_to_data_dir(client, tmp_path, monkeypatch):
    seen = []

    def spy_run(config, client=None, run_dir=None, doc=None, progress=None):
        seen.append((config.input_path.resolve(), run_dir.resolve()))
        return fake_run(config, client, run_dir, doc, progress)
    monkeypatch.setattr(jobs, "pipeline_run", spy_run)
    token = token_of(submit(client))
    wait_done(client, token)
    pdf, run_dir = seen[0]
    assert tmp_path.resolve() not in pdf.parents and tmp_path.resolve() not in run_dir.parents
    assert not pdf.exists() and not run_dir.exists()   # the temp dir is gone with the job


def test_jobs_queue_when_every_worker_is_busy(tmp_path, monkeypatch):
    gate = threading.Event()

    def slow_run(config, client=None, run_dir=None, doc=None, progress=None):
        gate.wait(5)
        return fake_run(config, client, run_dir, doc, progress)
    monkeypatch.setattr(jobs, "pipeline_run", slow_run)
    with TestClient(create_app(data_dir=tmp_path, models=["deepseek"], rate_per_hour=1000, workers=1)) as c:
        first = token_of(submit(c))
        second = token_of(submit(c))
        time.sleep(0.2)
        assert c.get(f"/api/jobs/{first}").json()["status"] == "running"
        s2 = c.get(f"/api/jobs/{second}").json()
        assert s2["status"] == "queued" and s2["queue_position"] == 0
        gate.set()
        assert wait_done(c, second)["status"] == "done"


def test_cloud_jobs_run_in_parallel_but_local_ones_one_at_a_time(tmp_path, monkeypatch):
    gate = threading.Event()

    def slow_run(config, client=None, run_dir=None, doc=None, progress=None):
        gate.wait(5)
        return fake_run(config, client, run_dir, doc, progress)
    monkeypatch.setattr(jobs, "pipeline_run", slow_run)
    with TestClient(create_app(data_dir=tmp_path / "cloud", models=["deepseek"], rate_per_hour=1000, workers=2)) as c:
        tokens = [token_of(submit(c)) for _ in range(2)]
        time.sleep(0.2)
        assert [c.get(f"/api/jobs/{t}").json()["status"] for t in tokens] == ["running", "running"]
        gate.set()
        for t in tokens:
            assert wait_done(c, t)["status"] == "done"
    gate.clear()
    with TestClient(create_app(data_dir=tmp_path / "local", models=["qwen2.5-1.5b"], rate_per_hour=1000, workers=2)) as c:
        tokens = [token_of(submit(c, model="qwen2.5-1.5b", api_key="")) for _ in range(2)]
        time.sleep(0.2)
        assert sorted(c.get(f"/api/jobs/{t}").json()["status"] for t in tokens) == ["queued", "running"]
        gate.set()
        for t in tokens:
            assert wait_done(c, t)["status"] == "done"


def test_example_page_serves_a_precomputed_job(tmp_path, monkeypatch):
    monkeypatch.setattr(jobs, "pipeline_run", fake_run)
    pdf = tmp_path / "OpenVAS_JuiceShop.pdf"
    pdf.write_bytes(PDF)
    example = tmp_path / "example"
    meta = jobs.build_example(pdf, "openvas", "deepseek", example)
    assert meta["records"] == 0 and meta["total_blocks"] == 3
    assert any("Segmented 3 finding blocks" in line for line in meta["log"])
    assert (example / jobs.EXAMPLE_META).is_file()
    with TestClient(create_app(data_dir=tmp_path / "data", models=["deepseek"], example_dir=example)) as c:
        page = c.get("/example")
        assert page.status_code == 200 and "Precomputed example" in page.text
        assert "Segmented 3 finding blocks" in page.text
        assert 'href="/example"' in c.get("/").text and 'href="/example"' in c.get("/app").text
        r = c.get("/example/download/xlsx")
        assert r.status_code == 200 and r.content == FINDING
        assert 'filename="openvas-OpenVAS_JuiceShop.xlsx"' in r.headers["content-disposition"]
        assert c.get("/example/download/pdf").status_code == 404
        r = c.get("/example/input.pdf")
        assert r.status_code == 200 and r.content == PDF
        assert 'filename="OpenVAS_JuiceShop.pdf"' in r.headers["content-disposition"]
    with TestClient(create_app(data_dir=tmp_path / "data2", models=["deepseek"], example_dir=tmp_path / "none")) as c:
        assert c.get("/example").status_code == 404
        assert 'href="/example"' not in c.get("/").text


def test_job_page_summarises_quality_and_names_lost_findings(client, monkeypatch):
    def lossy_run(config, client=None, run_dir=None, doc=None, progress=None):
        progress.segmented(3)
        progress.chunk_done(2, 3)
        run_dir.mkdir(parents=True, exist_ok=True)
        lost = [{"id": 2, "title": "<b>SMTP</b> too long line", "host": "10.0.0.1", "port": 25}]
        (run_dir / "run.json").write_text(json.dumps({"unrecovered_blocks": lost}), encoding="utf-8")
        record = VulnRecord(name="SMTP", severity="High")
        return RunResult(records=[record], duration_s=1.0, block_count=3), run_dir

    monkeypatch.setattr(jobs, "pipeline_run", lossy_run)
    token = token_of(submit(client))
    assert wait_done(client, token)["status"] == "done"
    page = client.get(f"/jobs/{token}").text
    assert "2 of 3 findings extracted." in page and "Not extracted: 1" in page
    assert "&lt;b&gt;SMTP&lt;/b&gt; too long line (10.0.0.1:25)" in page   # PDF text, escaped
    assert "1 records after merging repeats." in page


def test_job_page_says_when_every_finding_was_extracted(client):
    token = token_of(submit(client))
    wait_done(client, token)
    page = client.get(f"/jobs/{token}").text
    assert "All 3 findings were extracted." in page and "Not extracted" not in page


def test_estimate_counts_blocks_per_scanner_and_stores_nothing(client, tmp_path):
    sample = Path("resources/openvas/OpenVAS_JuiceShop.pdf").read_bytes()
    r = client.post("/api/estimate", files=[("report", ("a.pdf", sample, "application/pdf")),
                                            ("report", ("b.pdf", PDF, "application/pdf"))])
    assert r.status_code == 200
    first, second = r.json()["files"]
    assert first["blocks"]["openvas"] == 34 and set(first["blocks"]) == set(all_scanners())
    assert second == {"error": True}   # not a readable PDF
    assert not any((tmp_path / "jobs").iterdir())
    notice = client.get("/app?lang=en").text
    assert "$0.15 in / $0.60 out per 1M tokens is its off-peak rate" in notice


def test_estimate_is_rate_limited(client):
    files = {"report": ("a.pdf", b"not a pdf", "application/pdf")}
    for _ in range(ESTIMATES_PER_HOUR):
        assert client.post("/api/estimate", files=files).status_code == 200
    assert client.post("/api/estimate", files=files).status_code == 429


def test_privacy_page_and_footer_version(client):
    assert "What this demo stores" in client.get("/privacy").text
    assert "Privacidade" in client.get("/privacy?lang=pt").text
    assert "· v" in client.get("/").text


def test_full_queue_answers_busy(tmp_path, monkeypatch):
    gate = threading.Event()

    def slow_run(config, client=None, run_dir=None, doc=None, progress=None):
        gate.wait(5)
        return fake_run(config, client, run_dir, doc, progress)
    monkeypatch.setattr(jobs, "pipeline_run", slow_run)
    with TestClient(create_app(data_dir=tmp_path, models=["deepseek"], max_queue=2, rate_per_hour=1000)) as c:
        assert submit(c).status_code == 303
        assert submit(c).status_code == 303
        r = submit(c)
        assert r.status_code == 503 and "queue is full" in r.text
        gate.set()


def test_rate_limit_per_address(tmp_path, monkeypatch):
    monkeypatch.setattr(jobs, "pipeline_run", fake_run)
    with TestClient(create_app(data_dir=tmp_path, models=["deepseek"], rate_per_hour=2)) as c:
        assert submit(c).status_code == 303
        assert submit(c).status_code == 303
        r = submit(c)
        assert r.status_code == 429 and "Too many submissions" in r.text


def test_batch_creates_one_job_per_pdf_and_zips_them(client, tmp_path):
    import io
    import zipfile
    files = [("report", (f"scan-{i}.pdf", PDF, "application/pdf")) for i in range(3)]
    r = client.post("/jobs", data={"scanner": "openvas", "model": "deepseek", "api_key": KEY},
                    files=files, follow_redirects=False)
    assert r.status_code == 303 and "/batch/" in r.headers["location"]
    tokens = r.headers["location"].rsplit("/", 1)[1]
    assert len(tokens.split(".")) == 3
    for token in tokens.split("."):
        assert wait_done(client, token)["status"] == "done"
    page = client.get(f"/batch/{tokens}")
    assert page.status_code == 200 and "scan-2" in page.text
    r = client.get(f"/batch/{tokens}/download/xlsx")
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    names = sorted(zipfile.ZipFile(io.BytesIO(r.content)).namelist())
    assert names == ["openvas-scan-0.xlsx", "openvas-scan-1.xlsx", "openvas-scan-2.xlsx"]
    assert client.get("/batch/nope.nope").status_code == 404


def test_batch_counts_against_the_queue_once_per_pdf(tmp_path, monkeypatch):
    gate = threading.Event()

    def slow_run(config, client=None, run_dir=None, doc=None, progress=None):
        gate.wait(5)
        return fake_run(config, client, run_dir, doc, progress)
    monkeypatch.setattr(jobs, "pipeline_run", slow_run)
    with TestClient(create_app(data_dir=tmp_path, models=["deepseek"], max_queue=2, rate_per_hour=1000)) as c:
        files = [("report", (f"s{i}.pdf", PDF, "application/pdf")) for i in range(3)]
        r = c.post("/jobs", data={"scanner": "openvas", "model": "deepseek", "api_key": KEY},
                   files=files, follow_redirects=False)
        assert r.status_code == 503
        gate.set()


def test_pages_render(client):
    assert "Research" in client.get("/").text
    assert "Profile JSON" in client.get("/app").text


def test_security_headers_on_every_response(client):
    for path in ("/", "/app", "/api/health", "/static/style.css"):
        h = client.get(path).headers
        assert h["referrer-policy"] == "no-referrer", path
        assert "frame-ancestors 'none'" in h["content-security-policy"], path
        assert h["x-content-type-options"] == "nosniff", path


def test_language_switch_and_cookie(client):
    r = client.get("/?lang=pt")
    assert "Como funciona" in r.text and r.cookies.get("lang") == "pt"
    assert "Guia" in client.get("/app").text          # the cookie now carries the choice
    client.cookies.clear()
    assert "Cómo funciona" in client.get("/", headers={"accept-language": "es-ES,es;q=0.9"}).text
    r = client.post("/jobs", data={"scanner": "openvas", "model": "custom", "profile_json": "{nope"},
                    files={"report": ("r.pdf", PDF, "application/pdf")},
                    headers={"accept-language": "pt-BR"})
    assert r.status_code == 400 and "Perfil custom" in r.text
