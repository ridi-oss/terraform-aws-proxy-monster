import importlib
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch


class SettingsPathTest(unittest.TestCase):
    def test_settings_come_from_the_function_package_when_code_is_in_a_layer(self):
        settings = {
            "secret_prefix": "from-task-root/",
            "ecs_cluster": "c",
            "groups": {},
        }
        imported = sys.modules.pop("handler", None)
        try:
            with tempfile.TemporaryDirectory() as task_root:
                with open(os.path.join(task_root, "bootstrap-config.json"), "w") as f:
                    json.dump(settings, f)
                with patch.dict(os.environ, {"LAMBDA_TASK_ROOT": task_root}):
                    layered = importlib.import_module("handler")
            self.assertEqual(layered.CONFIG.secret_prefix, "from-task-root/")
            self.assertEqual(
                os.path.dirname(layered.RDS_CA_BUNDLE),
                os.path.dirname(layered.__file__),
            )
        finally:
            sys.modules.pop("handler", None)
            if imported is not None:
                sys.modules["handler"] = imported
