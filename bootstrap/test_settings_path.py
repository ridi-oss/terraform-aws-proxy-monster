import hashlib
import importlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).parent


def release_digest():
    files = [HERE / "handler.py", HERE / "requirements.txt"]
    digests = [hashlib.sha256(f.read_bytes()).hexdigest() for f in files]
    return hashlib.sha256("".join(digests).encode()).hexdigest()


class LayeredCodeTest(unittest.TestCase):
    def setUp(self):
        imported = sys.modules.pop("handler", None)

        def restore():
            sys.modules.pop("handler", None)
            if imported is not None:
                sys.modules["handler"] = imported

        self.addCleanup(restore)

    def load(self, **settings):
        base = {"secret_prefix": "from-task-root/", "ecs_cluster": "c", "groups": {}}
        with tempfile.TemporaryDirectory() as task_root:
            config = Path(task_root, "bootstrap-config.json")
            config.write_text(json.dumps(base | settings))
            with patch.dict(os.environ, {"LAMBDA_TASK_ROOT": task_root}):
                return importlib.import_module("handler")

    def test_settings_come_from_the_function_package(self):
        layered = self.load(code_sha256=release_digest())
        self.assertEqual(layered.CONFIG.secret_prefix, "from-task-root/")
        self.assertEqual(Path(layered.RDS_CA_BUNDLE).parent, HERE)

    def test_settings_of_another_release_are_refused(self):
        with self.assertRaisesRegex(Exception, "different module releases"):
            self.load(code_sha256="0" * 64)
