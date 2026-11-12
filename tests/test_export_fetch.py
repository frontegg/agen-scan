import io
import json
import os
import tempfile
import unittest
import urllib.error
import zipfile

from agenscan import export_fetch as ef


def _zip_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.json", "[]")
    return buf.getvalue()


class _Opener:
    def __init__(self, body):
        self.body, self.urls = body, []

    def open(self, req, timeout=None):
        self.urls.append(req.full_url)
        if isinstance(self.body, Exception):
            raise self.body
        return io.BytesIO(self.body)


class ExportFetchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = os.path.join(self.tmp.name, "out")
        self.dl = os.path.join(self.tmp.name, "dl")
        os.mkdir(self.dl)
        self.logs = []

    def manifest(self, files=None, doc=None):
        files = files if files is not None else [
            {"filename": "conversations-000.zip", "category": "conversations",
             "export_url": "https://claude.ai/export/x/download/1"},
            {"filename": "projects-000.zip", "category": "projects",
             "export_url": "https://claude.ai/export/x/download/2"}]
        path = os.path.join(self.tmp.name, "manifest.json")
        with open(path, "w") as fh:
            json.dump(doc if doc is not None else {"version": "1.0", "data_files": files}, fh)
        return path

    def fetch(self, opener, **kw):
        kw.setdefault("sleep", lambda s: None)
        kw.setdefault("open_url", lambda u: self.fail("the browser must not open"))
        return ef.fetch(self.manifest(), self.out, log=self.logs.append, opener=opener,
                        downloads_dir=self.dl, **kw)

    def test_direct_download_writes_private_zip_files(self):
        result = self.fetch(_Opener(_zip_bytes()))
        self.assertEqual((result["downloaded"], result["failed"]), (2, []))
        path = os.path.join(self.out, "conversations-000.zip")
        self.assertTrue(zipfile.is_zipfile(path))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertFalse([n for n in os.listdir(self.out) if n.endswith(".part")])

    def test_a_part_that_is_here_is_skipped(self):
        opener = _Opener(_zip_bytes())
        self.fetch(opener)
        result = self.fetch(opener)
        self.assertEqual((result["downloaded"], result["skipped"], len(opener.urls)), (0, 2, 2))

    def test_html_answer_fails_without_browser_and_leaves_no_file(self):
        result = self.fetch(_Opener(b"<!doctype html>"), browser=False)
        self.assertEqual(len(result["failed"]), 2)
        self.assertEqual(os.listdir(self.out), [])

    def test_http_error_fails_without_browser(self):
        err = urllib.error.HTTPError("https://claude.ai/x", 403, "no", {}, io.BytesIO(b""))
        self.assertEqual(len(self.fetch(_Opener(err), browser=False)["failed"]), 2)

    def test_browser_mode_opens_each_link_and_moves_the_file(self):
        opened = []

        def open_url(url):                       # the "browser" saves the file into the downloads folder
            opened.append(url)
            name = "conversations-000.zip" if url.endswith("/1") else "projects-000.zip"
            with open(os.path.join(self.dl, name), "wb") as fh:
                fh.write(_zip_bytes())

        opener = _Opener(b"<!doctype html>")
        result = self.fetch(opener, open_url=open_url)
        self.assertEqual((result["downloaded"], result["failed"]), (2, []))
        self.assertEqual(len(opened), 2)
        self.assertEqual(len(opener.urls), 1)    # one direct try, then the browser for the rest
        self.assertEqual(os.listdir(self.dl), [])
        self.assertEqual(sorted(os.listdir(self.out)), ["conversations-000.zip", "projects-000.zip"])

    def test_browser_mode_takes_a_file_with_a_different_name(self):
        def open_url(url):
            name = "conversations-000 (1).zip" if url.endswith("/1") else "projects-000.zip"
            with open(os.path.join(self.dl, name), "wb") as fh:
                fh.write(_zip_bytes())

        with open(os.path.join(self.dl, "old.zip"), "wb") as fh:
            fh.write(_zip_bytes())
        result = self.fetch(_Opener(b"html"), open_url=open_url)
        self.assertEqual(result["failed"], [])
        self.assertEqual(os.listdir(self.dl), ["old.zip"])

    def test_downloads_folder_that_cannot_be_read_is_an_error(self):
        with self.assertRaises(ef.ManifestError):
            ef.fetch(self.manifest(), self.out, log=self.logs.append, opener=_Opener(b"html"),
                     downloads_dir=os.path.join(self.tmp.name, "none"), sleep=lambda s: None,
                     open_url=lambda u: None)

    def test_one_dead_link_does_not_stop_the_other_parts(self):
        def open_url(url):
            if url.endswith("/2"):
                with open(os.path.join(self.dl, "projects-000.zip"), "wb") as fh:
                    fh.write(_zip_bytes())

        result = self.fetch(_Opener(b"html"), open_url=open_url, wait=6)
        self.assertEqual((result["downloaded"], result["failed"]), (1, ["conversations-000.zip"]))
        self.assertEqual(os.listdir(self.out), ["projects-000.zip"])

    def test_browser_mode_times_out(self):
        result = self.fetch(_Opener(b"html"), open_url=lambda u: None, wait=4)
        self.assertEqual(len(result["failed"]), 2)

    def test_file_already_in_downloads_is_taken_without_the_browser(self):
        for name in ("conversations-000.zip", "projects-000.zip"):
            with open(os.path.join(self.dl, name), "wb") as fh:
                fh.write(_zip_bytes())
        self.assertEqual(self.fetch(_Opener(b"html"))["downloaded"], 2)

    def test_manifest_is_refused(self):
        ok = "https://claude.ai/e/1"
        bad = [
            [{"filename": "a-000.zip", "export_url": "https://evil.example/e"}],
            [{"filename": "a-000.zip", "export_url": "http://claude.ai/e"}],
            [{"filename": "a-000.zip", "export_url": "https://claude.ai.evil.example/e"}],
            [{"filename": "../a-000.zip", "export_url": ok}],
            [{"filename": "/etc/a-000.zip", "export_url": ok}],
            [{"filename": "a-000.zip", "export_url": ok}, {"filename": "a-000.zip", "export_url": ok}],
            ["text"],
            [],
        ]
        for files in bad:
            with self.assertRaises(ef.ManifestError, msg=str(files)):
                ef.read_manifest(self.manifest(files))
        with self.assertRaises(ef.ManifestError):
            ef.read_manifest(self.manifest(doc=["no"]))
        with self.assertRaises(ef.ManifestError):
            ef.read_manifest(os.path.join(self.tmp.name, "missing.json"))

    def test_links_never_reach_the_log(self):
        self.fetch(_Opener(_zip_bytes()))
        self.assertNotIn("/export/x", "\n".join(self.logs))


if __name__ == "__main__":
    unittest.main()
