import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from commander.directory_api import server
from commander.enrollment import Enrollment

class EnrollmentApiTests(unittest.TestCase):
    def test_enrollment_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "directory.sqlite")
            store = Enrollment(path)
            http = server(path, {"static-device": ("test-org", "unused")}, 0)
            worker = threading.Thread(target=http.serve_forever, daemon=True)
            worker.start()
            def post(route, body, credentials=None):
                headers = {"Content-Type": "application/json"}
                if credentials:
                    headers.update({"X-Device-ID": credentials["identity"], "Authorization": "Bearer " + credentials["token"]})
                request = Request("http://127.0.0.1:%d%s" % (http.server_port, route), json.dumps(body).encode(), headers)
                try:
                    with urlopen(request, timeout=3) as response:
                        return response.status, json.load(response)
                except HTTPError as error:
                    with error:
                        return error.code, json.load(error)
            try:
                reserved = store.issue("test-org", "static-device")
                self.assertEqual(post("/v1/enroll", {"invitation": reserved})[0], 403)
                invite = store.issue("test-org", "test.device")
                status, device = post("/v1/enroll", {"invitation": invite})
                self.assertEqual(status, 200)
                self.assertEqual(post("/v1/enroll", {"invitation": invite})[0], 403)
                self.assertEqual(post("/v1/report", {"name":"Test","addresses":["192.0.2.1"],"services":{"ssh":22}}, device)[0], 200)
                self.assertEqual(post("/v1/lookup", {"identity":"test.device"}, device)[0], 200)
                status, listing = post("/v1/list", {"after": ""}, device)
                self.assertEqual(status, 200)
                self.assertEqual([d["identity"] for d in listing["devices"]], ["test.device"])
                self.assertEqual(post("/v1/list", {"after": "test.device"}, device)[1]["devices"], [])
                other = store.redeem(store.issue("test-org", "test.viewer"))
                status, session = post("/v1/ice/create", {"target": "test.device"}, other)
                self.assertEqual(status, 200)
                key = session["session"]
                self.assertEqual(post("/v1/ice/publish", {"session":key,"kind":"done","value":None}, device)[0], 200)
                self.assertEqual(post("/v1/ice/poll", {"session":key}, other)[1]["messages"], [{"kind":"done","value":None}])
                outgoing = post("/v1/ice/create", {"target":"test.viewer"}, device)[1]["session"]
                self.assertEqual(post("/v1/ice/incoming", {}, other)[1]["sessions"], [{"session":outgoing,"peer":"test.device"}])
                store.revoke("test.device")
                self.assertEqual(post("/v1/lookup", {"identity":"test.device"}, device)[0], 401)
                self.assertEqual(post("/v1/ice/incoming", {}, device)[0], 401)
                self.assertEqual(post("/v1/lookup", {"identity":"test.device"}, other)[0], 404)
                self.assertEqual(post("/v1/list", {}, other)[1]["devices"], [])
                self.assertEqual(post("/v1/ice/incoming", {}, other)[1]["sessions"], [])
                self.assertEqual(post("/v1/ice/poll", {"session":key}, other)[0], 403)
                self.assertEqual(post("/v1/ice/publish", {"session":key,"kind":"done","value":None}, other)[0], 403)
                self.assertEqual(post("/v1/ice/create", {"target":"test.device"}, other)[0], 403)
            finally:
                http.shutdown()
                http.server_close()
                worker.join()
