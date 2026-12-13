import json
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import intel


class IntelTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        p = patch.object(intel, "DB", Path(folder.name)/"test.sqlite")
        p.start()
        self.addCleanup(p.stop)
        intel.init()

    @patch("intel.download")
    def test_keep_snapshot(self, download):
        sample = {"count":1, "dateReleased":"2026-01-03", "vulnerabilities":[
            dict(cveID="CVE-2025-0001", dateAdded="2026-01-02", vulnerabilityName="Example", requiredAction="Update")]}
        download.return_value = json.dumps(sample).encode()
        intel.update("CISA KEV",intel.CISA)
        sample.update(dateReleased="2026-01-01")
        download.return_value = json.dumps(sample).encode()
        intel.update("CISA KEV",intel.CISA)
        self.assertEqual(intel.status()["sources"][0][2:], ("2026-01-03","ValueError"))
        download.side_effect = OSError()
        intel.update("CISA KEV",intel.CISA)
        self.assertIn("Example", intel.lookup("CVE-2025-0001")["answer"])
        self.assertEqual(intel.status()["sources"][0][-1],"OSError")

    @patch("intel.download")
    def test_rejection_and_old_revision(self, download):
        record = dict(id="CVE-2025-0001", published="2025-10-10",lastModified="2025-10-10",
                      vulnStatus="Published", descriptions=[dict(lang="en",value="Test")])
        for state, day in (("Published","10"),("Rejected","12"),("Published","11")):
            record.update(vulnStatus=state,lastModified="2025-10-"+day)
            download.return_value = json.dumps(dict(timestamp="2025-10-12",resultsPerPage=1,
                totalResults=1,vulnerabilities=[dict(cve=record)])).encode()
            intel.update("NVD recent","test")
        with closing(intel.connect()) as db:
            self.assertEqual(db.execute("SELECT summary FROM issues").fetchone(),("",))
        self.assertIsNone(intel.lookup("hi"))

    @patch("intel.update")
    def test_schedule(self, update):
        with closing(intel.connect()) as db, db:
            db.executemany("INSERT INTO feeds VALUES(?,?,NULL,NULL)", [(k,int(intel.time.time())) for k in intel.feeds()])
        intel.sync()
        update.assert_not_called()
        with closing(intel.connect()) as db, db:
            db.execute("UPDATE feeds SET checked=checked-7300")
        intel.sync()
        self.assertEqual({c.args[0] for c in update.call_args_list},{"NVD API","CISA KEV","NVD recent","NVD modified"})
