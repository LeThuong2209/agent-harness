"""Chọn lệnh `harness` theo hệ điều hành đang cài: `bin/harness` (Python với `-I`) trên macOS và Linux, `harness.windows` trên Windows."""

import sys
from hatchling.builders.hooks.plugin.interface import BuildHookInterface
from hatchling.metadata.plugin.interface import MetadataHookInterface

class CommandHook(MetadataHookInterface):
    def update(self, metadata):
        metadata["scripts"] = {"harness": "harness.windows:main"} if sys.platform == "win32" else {}

class ScriptHook(BuildHookInterface):
    def initialize(self, version, build_data):
        if sys.platform != "win32":
            build_data["shared_scripts"]["bin/harness"] = "harness"
